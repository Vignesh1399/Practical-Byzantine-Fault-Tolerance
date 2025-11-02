package core

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"pbft/utils"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) sendPrepareToCollector(collectorAddr string, request *proto.PrepareRequest) {
	client, ok := s.Connections[collectorAddr]
	if !ok {
		log.Printf("[Node: %s] Invalid collector address: %s", s.NodeId, collectorAddr)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.Prepare(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending Prepare to %s: %v", s.NodeId, collectorAddr, err)
	}
}

func (s *PbftServer) Prepare(ctx context.Context, request *proto.PrepareRequest) (*emptypb.Empty, error) {
	s.Mu.RLock()
	//log.Println("Prepare grabbing lock")
	//defer s.Mu.Unlock()
	if IsDead(s.State) || s.State == ViewChanging || request.View != s.CurrentView {
		log.Printf("[Node: %s] Rejecting Prepare. State: %s, CurrentView: %d, RequestView: %d", s.NodeId, s.State, s.CurrentView, request.View)
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state or view")
	}

	peers := s.Peers
	f := s.F
	s.Mu.RUnlock()

	replicaPublicKey, ok := s.PublicKeys[request.ReplicaId]
	if !ok {
		return nil, fmt.Errorf("unknown replica")
	}
	if !utils.VerifyPrepare(request, replicaPublicKey) {
		return nil, fmt.Errorf("invalid prepare signature")
	}
	n := request.SequenceNumber
	v := request.View

	s.Mu.RLock()
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	entry, ok := s.getLogEntry(n)
	if !ok {
		return nil, fmt.Errorf("no log entry at %d", n)
	}
	if !bytes.Equal(entry.Digest, request.Digest) {
		// print entry and request log
		log.Printf("[Node: %s] Digest mismatch for n=%d. Entry Digest: %+v, Request Digest: %+v", s.NodeId, n, entry, request)

		return nil, fmt.Errorf("digest not matching")
	}

	// Always collect the Prepare vote first (even if already Prepared/Committed) for catchup
	collector := s.getOrCreatePrepareCollector(n)
	collector.mu.Lock()
	_, exists := collector.prepareVotes[request.ReplicaId]
	if exists {
		collector.mu.Unlock()
		// Already voted, but check if we need to broadcast for catchup
		s.LogMu.RLock()
		entryState := entry.State
		hasPrepareCert := entry.PrepareCert != nil
		s.LogMu.RUnlock()

		if entryState >= Prepared && !hasPrepareCert {
			// Need to check if we have enough votes to broadcast certificate for catchup
			collector.mu.Lock()
			totalVotes := len(collector.prepareVotes)
			collector.mu.Unlock()

			requiredVotes := len(peers) - f - 1
			if totalVotes >= requiredVotes {
				collector.mu.Lock()
				cert := &proto.PrepareCertificate{
					View:           v,
					SequenceNumber: n,
					Digest:         entry.Digest,
				}
				for _, vote := range collector.prepareVotes {
					cert.PrepareRequests = append(cert.PrepareRequests, vote)
				}
				collector.mu.Unlock()

				s.LogMu.Lock()
				if entry.PrepareCert == nil {
					entry.PrepareCert = cert
					s.LogMu.Unlock()
					log.Printf("[Primary %s] Prepare Quorum (v=%d, n=%d) for already-committed entry. Broadcasting Certificate for catchup", myNodeId, v, n)
					for _, peerAddr := range peers {
						go s.broadcastPrepareCert(peerAddr, cert)
					}
				} else {
					s.LogMu.Unlock()
				}
			}
		}
		return &emptypb.Empty{}, nil
	}
	collector.prepareVotes[request.ReplicaId] = request
	totalVotes := len(collector.prepareVotes)
	collector.mu.Unlock()

	log.Printf("[Primary %s] Received Prepare from %s for (v=%d, n=%d). Total prepares: %d\n", myNodeId, request.ReplicaId, v, n, totalVotes)

	// If already Prepared or beyond, check if we can proceed to Committed state
	// The Commit handler will handle execution
	if entry.State >= Prepared {
		// Check if we have enough Commits to move to Committed state
		commitCollector := s.getOrCreateCommitCollector(n)
		commitCollector.mu.Lock()
		totalCommits := len(commitCollector.commitVotes)
		commitCollector.mu.Unlock()

		requiredCommits := len(peers) - f
		if totalCommits >= requiredCommits {
			// We have enough commits, check if certificate needs to be broadcast
			s.LogMu.Lock()
			if entry.State == Prepared && entry.CommitCert == nil {
				s.LogMu.Unlock()
				// Trigger commit certificate broadcast
				log.Printf("[Node %s] Already Prepared for (v=%d, n=%d) with enough Commits, triggering Commit cert broadcast", myNodeId, v, n)
				commitCollector.mu.Lock()
				cert := &proto.CommitCertificate{
					View:           v,
					SequenceNumber: n,
					Digest:         entry.Digest,
				}
				for _, vote := range commitCollector.commitVotes {
					cert.CommitRequests = append(cert.CommitRequests, vote)
				}
				commitCollector.mu.Unlock()

				for _, peerAddr := range peers {
					go s.broadcastCommitCert(peerAddr, cert)
				}
			} else {
				s.LogMu.Unlock()
			}
		}

		// Check if we need to broadcast PrepareCertificate for catchup (even if already Prepared/Committed)
		requiredVotes := len(peers) - f - 1
		if totalVotes >= requiredVotes {
			s.LogMu.Lock()
			if entry.PrepareCert == nil {
				// Create certificate for catchup purposes
				collector.mu.Lock()
				cert := &proto.PrepareCertificate{
					View:           v,
					SequenceNumber: n,
					Digest:         entry.Digest,
				}
				for _, vote := range collector.prepareVotes {
					cert.PrepareRequests = append(cert.PrepareRequests, vote)
				}
				collector.mu.Unlock()
				entry.PrepareCert = cert
				s.LogMu.Unlock()

				log.Printf("[Primary %s] Prepare Quorum (v=%d, n=%d) for already-committed entry. Broadcasting Certificate for catchup", myNodeId, v, n)
				for _, peerAddr := range peers {
					go s.broadcastPrepareCert(peerAddr, cert)
				}
			} else {
				s.LogMu.Unlock()
			}
		}

		return &emptypb.Empty{}, nil
	}

	// Normal case: entry not yet Prepared
	requiredVotes := len(peers) - f - 1
	if totalVotes >= requiredVotes {
		s.LogMu.Lock()
		if entry.State < Prepared {
			s.LogMu.Unlock()

			log.Printf("[Primary %s] Prepare Quorum (v=%d, n=%d). Broadcasting Certificate", myNodeId, v, n)
			collector.mu.Lock()
			cert := &proto.PrepareCertificate{
				View:           v,
				SequenceNumber: n,
				Digest:         entry.Digest,
			}
			for _, vote := range collector.prepareVotes {
				cert.PrepareRequests = append(cert.PrepareRequests, vote)
			}
			collector.mu.Unlock()

			for _, peerAddr := range peers {
				go s.broadcastPrepareCert(peerAddr, cert)
			}
		} else {
			s.LogMu.Unlock()
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) broadcastPrepareCert(peer string, cert *proto.PrepareCertificate) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.BroadcastPrepareCert(ctx, cert)
	if err != nil {
		log.Printf("[Node: %s] Error broadcasting PrepareCert to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) BroadcastPrepareCert(ctx context.Context, cert *proto.PrepareCertificate) (*emptypb.Empty, error) {
	s.Mu.RLock()
	//log.Println("Broadcast Prepare Cert grabbing lock")
	if IsDead(s.State) || s.State == ViewChanging || cert.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
	myPrivateKey := s.PrivateKey
	s.Mu.RUnlock()

	n := cert.SequenceNumber
	v := cert.View

	entry, ok := s.getLogEntry(n)
	if !ok {
		return nil, fmt.Errorf("no pre-prepare %d", n)
	}
	// If already Prepared or beyond, check if we can proceed to Commit phase
	if entry.State >= Prepared {
		// IMPORTANT: We must still send our Commit vote even if already Prepared
		// This is crucial for catchup - the primary needs our vote to broadcast CommitCertificate
		// If entry is Prepared but doesn't have a CommitCert, we need to send our Commit vote
		s.LogMu.RLock()
		entryCommitCert := entry.CommitCert
		s.LogMu.RUnlock()

		commitCollector := s.getOrCreateCommitCollector(n)
		commitCollector.mu.Lock()
		_, hasVoted := commitCollector.commitVotes[myNodeId]
		totalCommits := len(commitCollector.commitVotes)
		commitCollector.mu.Unlock()

		// Send Commit vote if we haven't already voted AND entry doesn't have CommitCert yet
		// (if it has CommitCert, we're already committed, no need to send vote)
		if !hasVoted && entryCommitCert == nil {
			commitRequest := &proto.CommitRequest{
				View:           v,
				SequenceNumber: n,
				Digest:         entry.Digest,
				ReplicaId:      myNodeId,
			}
			sig, err := utils.SignCommit(commitRequest, myPrivateKey)
			if err != nil {
				log.Printf("[Node %s] Failed to sign Commit for n=%d: %v", myNodeId, n, err)
			} else {
				commitRequest.Signature = sig
				collectorAddr := peers[int(v)%len(peers)]
				go s.sendCommitToCollector(collectorAddr, commitRequest)
				log.Printf("[Node %s] Sending Commit vote for (v=%d, n=%d) after receiving PrepareCert (entry already Prepared)", myNodeId, v, n)

				// Update total commits after sending (optimistic count)
				commitCollector.mu.Lock()
				totalCommits = len(commitCollector.commitVotes) + 1 // +1 for our vote we just sent
				commitCollector.mu.Unlock()
			}
		}

		// Check if we have enough Commits to move to Committed state
		requiredCommits := len(peers) - f
		if totalCommits >= requiredCommits {
			// We have enough commits, check if certificate needs to be broadcast
			s.LogMu.Lock()
			if entry.State == Prepared && entry.CommitCert == nil {
				s.LogMu.Unlock()
				// Trigger commit certificate broadcast
				log.Printf("[Node %s] Already Prepared for (v=%d, n=%d) with enough Commits, triggering Commit cert broadcast", myNodeId, v, n)
				commitCollector.mu.Lock()
				cert := &proto.CommitCertificate{
					View:           v,
					SequenceNumber: n,
					Digest:         entry.Digest,
				}
				for _, vote := range commitCollector.commitVotes {
					cert.CommitRequests = append(cert.CommitRequests, vote)
				}
				commitCollector.mu.Unlock()

				for _, peerAddr := range peers {
					go s.broadcastCommitCert(peerAddr, cert)
				}
			} else if entry.State >= Committed {
				s.LogMu.Unlock()
				// Check if we can execute if already committed
				s.ExecMu.Lock()
				s.tryExecutePending()
				s.ExecMu.Unlock()
			} else {
				s.LogMu.Unlock()
			}
		}
		return &emptypb.Empty{}, nil
	}
	if !bytes.Equal(entry.Digest, cert.Digest) {
		return nil, fmt.Errorf("digest mismatch")
	}
	requiredVotes := len(peers) - f - 1
	if len(cert.PrepareRequests) < requiredVotes {
		return nil, fmt.Errorf("insufficient certs for votes")
	}

	voters := make(map[string]bool)
	for _, vote := range cert.PrepareRequests {
		// what if key not there
		if voters[vote.ReplicaId] {
			continue
		}
		replicaPublicKey, ok := s.PublicKeys[vote.ReplicaId]
		if !ok {
			return nil, fmt.Errorf("unknown replica in certificate")
		}
		if !utils.VerifyPrepare(vote, replicaPublicKey) {
			return nil, fmt.Errorf("invalid cert signature from %s", vote.ReplicaId)
		}
		voters[vote.ReplicaId] = true
	}
	if len(voters) < requiredVotes {
		return nil, fmt.Errorf("insufficient unique cert votes")
	}

	log.Printf("[Node %s] Prepare Certificate OK (v=%d, n=%d)", myNodeId, v, n)

	s.LogMu.Lock()
	entry.State = Prepared
	entry.PrepareCert = cert
	s.LogMu.Unlock()

	commitRequest := &proto.CommitRequest{
		View:           v,
		SequenceNumber: n,
		Digest:         cert.Digest,
		ReplicaId:      myNodeId,
	}
	sig, err := utils.SignCommit(commitRequest, myPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("falied to sign commit: %w", err)
	}
	commitRequest.Signature = sig

	collectorAddr := peers[int(v)%len(peers)]
	go s.sendCommitToCollector(collectorAddr, commitRequest)
	return &emptypb.Empty{}, nil
}
