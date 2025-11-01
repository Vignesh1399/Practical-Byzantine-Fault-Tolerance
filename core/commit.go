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

func (s *PbftServer) broadcastCommitCert(peer string, cert *proto.CommitCertificate) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.BroadcastCommitCert(ctx, cert)
	if err != nil {
		log.Printf("[Node: %s] Error broadcasting CommitCert to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) sendCommitToCollector(collectorAddr string, request *proto.CommitRequest) {
	client, ok := s.Connections[collectorAddr]
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.Commit(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending Commit to %s: %v", s.NodeId, collectorAddr, err)
	}
}

func (s *PbftServer) Commit(ctx context.Context, request *proto.CommitRequest) (*emptypb.Empty, error) {
	s.Mu.RLock()
	//log.Println("Commit grabbing lock")
	if IsDead(s.State) || s.State == ViewChanging || request.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	peers := s.Peers
	f := s.F
	s.Mu.RUnlock()

	replicaPubKey, ok := s.PublicKeys[request.ReplicaId]
	if !ok {
		return nil, fmt.Errorf("unknown replica")
	}

	if !utils.VerifyCommit(request, replicaPubKey) {
		return nil, fmt.Errorf("invalid Commit signature")
	}

	n := request.SequenceNumber
	v := request.View
	entry, ok := s.getLogEntry(n)
	if !ok {
		return nil, fmt.Errorf("no log entry for sequence %d", n)
	}
	if !bytes.Equal(entry.Digest, request.Digest) {
		return nil, fmt.Errorf("digest mismatch")
	}
	if entry.State >= Committed {
		s.Mu.Lock()
		if s.requestTimer != nil {
			s.stopRequestTimer()
		}
		s.Mu.Unlock()
		return &emptypb.Empty{}, nil
	}

	collector := s.getOrCreateCommitCollector(n)

	collector.mu.Lock()
	_, exists := collector.commitVotes[request.ReplicaId]
	if exists {
		collector.mu.Unlock()
		return nil, fmt.Errorf("duplicate vote")
	}
	log.Printf("[Primary %s] Received Commit from %s for (v=%d, n=%d). Total commits: %d\n", s.NodeId, request.ReplicaId, v, n, len(collector.commitVotes))
	collector.commitVotes[request.ReplicaId] = request
	totalVotes := len(collector.commitVotes)
	collector.mu.Unlock()

	s.Mu.RLock()
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	requiredVotes := len(peers) - f
	if entry.State >= Prepared && totalVotes >= requiredVotes {
		s.LogMu.Lock()
		if entry.State < Committed {
			s.LogMu.Unlock()

			log.Printf("[Primary %s] Commit Quorum (v=%d, n=%d). Broadcasting Certificate", myNodeId, v, n)

			collector.mu.Lock()
			cert := &proto.CommitCertificate{
				View:           v,
				SequenceNumber: n,
				Digest:         entry.Digest,
			}
			for _, vote := range collector.commitVotes {
				cert.CommitRequests = append(cert.CommitRequests, vote)
			}
			collector.mu.Unlock()

			for _, peerAddr := range peers {
				go s.broadcastCommitCert(peerAddr, cert)
			}
		} else {
			s.LogMu.Unlock()
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) processCommitCert(cert *proto.CommitCertificate) error {
	s.Mu.RLock()
	if IsDead(s.State) || s.State == ViewChanging || cert.View != s.CurrentView {
		s.Mu.RUnlock()
		return fmt.Errorf("invalid state/view")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	n := cert.SequenceNumber
	v := cert.View
	entry, ok := s.getLogEntry(n)
	if !ok {
		log.Printf("[Node %s] No log entry %d CommitCert", myNodeId, n)
		return fmt.Errorf("no pre-prepare %d", n)
	}
	if entry.State >= Committed {
		log.Printf("[Node %s] Already Committed for n=%d", myNodeId, n)
		s.Mu.Lock()
		if s.requestTimer != nil {
			s.stopRequestTimer()
		}
		s.Mu.Unlock()
		return nil
	}
	if !bytes.Equal(entry.Digest, cert.Digest) {
		return fmt.Errorf("[Node %s] digest mismatch n=%d", myNodeId, n)
	}
	requiredVotes := len(peers) - f
	if len(cert.CommitRequests) < requiredVotes {
		return fmt.Errorf("[Node %s] insufficient commit certs for n=%d", myNodeId, n)
	}

	voters := make(map[string]bool)
	for _, vote := range cert.CommitRequests {
		if voters[vote.ReplicaId] {
			continue
		}
		replicaPublicKey, ok := s.PublicKeys[vote.ReplicaId]
		if !ok {
			return fmt.Errorf("unknown replica in certificate")
		}
		if !utils.VerifyCommit(vote, replicaPublicKey) {
			return fmt.Errorf("invalid cert signature from %s", vote.ReplicaId)
		}
		voters[vote.ReplicaId] = true
	}
	if len(voters) < requiredVotes {
		return fmt.Errorf("insufficient unique cert votes")
	}

	log.Printf("[Node %s] Commit Certificate OK (v=%d, n=%d)", myNodeId, v, n)
	s.LogMu.Lock()
	entry.State = Committed
	entry.CommitCert = cert
	s.LogMu.Unlock()

	s.ExecMu.Lock()
	s.Pending[n] = entry.Request

	s.tryExecutePending()

	s.ExecMu.Unlock()

	return nil
}

func (s *PbftServer) tryExecutePending() {
	// ExecMu lock grabbed by caller
	for {
		nextSeq := s.LastExecSeq + 1
		requestToExec, hasPending := s.Pending[nextSeq]

		if !hasPending {
			break
		}

		entry, ok := s.getLogEntry(nextSeq)
		if !ok || entry.State < Committed {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
		defer cancel()

		result, message, execErr := s.executeTransaction(ctx, nextSeq, requestToExec)

		if execErr != nil {
			log.Printf("[Node %s] Error executing transaction for n=%d: %v", s.NodeId, nextSeq, execErr)
			break
		}

		delete(s.Pending, nextSeq)
		s.LastExecSeq = nextSeq

		s.LogMu.Lock()
		if entry.State < Executed {
			entry.State = Executed
		}
		s.LogMu.Unlock()

		s.Mu.Lock()
		log.Printf("[Node %s] COMMIT Stopping request timer after execution.", s.NodeId)
		s.stopRequestTimer()
		if len(s.Pending) > 0 && s.State == Backup {
			s.startRequestTimer()
			log.Printf("[Node %s] COMMIT Starting request timer due to pending requests.", s.NodeId)
		}
		s.Mu.Unlock()

		s.Mu.RLock()
		v := s.CurrentView
		myNodeId := s.NodeId
		s.Mu.RUnlock()

		log.Printf("[Node %s] Executed request (v=%d, n=%d)", myNodeId, v, nextSeq)

		go s.sendReplyToClient(entry.Request, result, message)
	}
}

func (s *PbftServer) BroadcastCommitCert(ctx context.Context, cert *proto.CommitCertificate) (*emptypb.Empty, error) {
	err := s.processCommitCert(cert)
	return &emptypb.Empty{}, err
}
