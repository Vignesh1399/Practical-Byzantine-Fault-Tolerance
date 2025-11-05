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
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("Prepare: %+v", request))
	s.Mu.Unlock()
	s.Mu.RLock()
	if IsDead(s.State) || s.State == ViewChanging || request.View != s.CurrentView {
		log.Printf("[Node: %s] Rejecting Prepare. State: %s, CurrentView: %d, RequestView: %d", s.NodeId, s.State, s.CurrentView, request.View)
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state or view")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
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

	entry, ok := s.getLogEntry(n)
	if !ok {
		return nil, fmt.Errorf("no log entry at %d", n)
	}
	if !bytes.Equal(entry.Digest, request.Digest) {
		log.Printf("[Node: %s] Digest mismatch for n=%d", s.NodeId, n)
		return nil, fmt.Errorf("digest not matching")
	}

	// SIMPLIFIED: Collect vote (ignore duplicates silently)
	collector := s.getOrCreatePrepareCollector(n)
	collector.mu.Lock()
	if _, exists := collector.prepareVotes[request.ReplicaId]; !exists {
		collector.prepareVotes[request.ReplicaId] = request
		log.Printf("[Primary %s] Received Prepare from %s for (v=%d, n=%d). Total prepares: %d\n", myNodeId, request.ReplicaId, v, n, len(collector.prepareVotes))
	}
	totalVotes := len(collector.prepareVotes)
	collector.mu.Unlock()

	// SIMPLIFIED: Check quorum and broadcast certificate (always broadcast if quorum reached)
	requiredVotes := len(peers) - f - 1
	if totalVotes >= requiredVotes {
		// Attack: Crash - Primary doesn't change status to Prepared or broadcast PrepareCertificate
		if s.shouldCrash() {
			log.Printf("[Primary %s] ATTACK: Crash - not changing status to Prepared or broadcasting PrepareCertificate", myNodeId)
			return &emptypb.Empty{}, nil
		}

		// Always create and broadcast certificate when quorum is reached
		// Get entry digest (read-only check)
		entryDigest := entry.Digest

		collector.mu.Lock()
		cert := &proto.PrepareCertificate{
			View:           v,
			SequenceNumber: n,
			Digest:         entryDigest,
		}
		for _, vote := range collector.prepareVotes {
			cert.PrepareRequests = append(cert.PrepareRequests, vote)
		}
		collector.mu.Unlock()

		// Re-get entry with write lock to ensure we modify the current entry in map
		s.LogMu.Lock()
		currentEntry, ok := s.Log[n]
		if !ok {
			s.LogMu.Unlock()
			log.Printf("[Primary %s] Entry %d disappeared between get and set", myNodeId, n)
			return nil, fmt.Errorf("entry disappeared")
		}
		if !bytes.Equal(currentEntry.Digest, entryDigest) {
			s.LogMu.Unlock()
			return nil, fmt.Errorf("entry digest changed")
		}
		currentEntry.PrepareCert = cert
		s.LogMu.Unlock()

		log.Printf("[Primary %s] Prepare Quorum (v=%d, n=%d). Broadcasting PrepareCertificate", myNodeId, v, n)

		for _, peerAddr := range peers {
			// Attack: In-Dark - don't send to certain nodes
			if !s.shouldSendToInDark(peerAddr) {
				log.Printf("[Primary %s] ATTACK: InDark - not broadcasting PrepareCert to %s", myNodeId, peerAddr)
				continue
			}
			go s.broadcastPrepareCert(peerAddr, cert)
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
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("BroadcastPrepareCert: %+v", cert))
	s.Mu.Unlock()
	s.Mu.RLock()
	if IsDead(s.State) || s.State == ViewChanging || cert.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	peers := s.Peers
	myNodeId := s.NodeId
	myPrivateKey := s.PrivateKey
	s.Mu.RUnlock()

	n := cert.SequenceNumber
	v := cert.View

	// Validate entry exists and get digest (read-only check)
	entry, ok := s.getLogEntry(n)
	if !ok {
		return nil, fmt.Errorf("no log entry for n=%d", n)
	}
	entryDigest := entry.Digest
	if !bytes.Equal(entryDigest, cert.Digest) {
		return nil, fmt.Errorf("digest mismatch in PrepareCert")
	}

	// Validate certificate
	requiredVotes := len(peers) - s.F - 1
	if len(cert.PrepareRequests) < requiredVotes {
		return nil, fmt.Errorf("insufficient prepare votes in certificate")
	}

	// Re-get entry with write lock to ensure we modify the current entry in map
	s.LogMu.Lock()
	currentEntry, ok := s.Log[n]
	if !ok {
		s.LogMu.Unlock()
		log.Printf("[Node %s] Entry %d disappeared during PrepareCert processing", myNodeId, n)
		return nil, fmt.Errorf("entry disappeared")
	}
	if !bytes.Equal(currentEntry.Digest, entryDigest) {
		s.LogMu.Unlock()
		return nil, fmt.Errorf("entry digest changed during PrepareCert processing")
	}
	currentEntry.PrepareCert = cert
	// Attack: Crash - Backup doesn't update status to Prepared or send Commit vote
	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not updating status to Prepared or sending Commit vote (backup)", myNodeId)
		s.LogMu.Unlock()
		return &emptypb.Empty{}, nil
	}
	// Only update state if current state is less than Prepared
	if currentEntry.State < Prepared {
		currentEntry.State = Prepared
	} else if currentEntry.State > Prepared {
		log.Printf("[Node %s] BroadcastPrepareCert: Entry n=%d already has state %s, not downgrading to Prepared", myNodeId, n, currentEntry.State)
	}
	// Save digest for use after releasing lock
	commitDigest := currentEntry.Digest
	s.LogMu.Unlock()

	log.Printf("[Node %s] Prepare Certificate OK (v=%d, n=%d)", myNodeId, v, n)

	// SIMPLIFIED: Always send Commit vote
	commitMessage := &proto.CommitRequest{
		View:           v,
		SequenceNumber: n,
		Digest:         commitDigest,
		ReplicaId:      myNodeId,
	}

	// Attack: Invalid Signature
	if s.shouldInvalidSignature() {
		commitMessage.Signature = []byte("invalid_signature")
		log.Printf("[Node %s] ATTACK: InvalidSignature - sending invalid Commit signature", myNodeId)
	} else {
		sig, err := utils.SignCommit(commitMessage, myPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to sign Commit: %w", err)
		}
		commitMessage.Signature = sig
	}

	collectorAddr := peers[int(v)%len(peers)]

	// Attack: In-Dark - don't send to certain nodes
	if !s.shouldSendToInDark(collectorAddr) {
		log.Printf("[Node %s] ATTACK: InDark - not sending Commit to %s", myNodeId, collectorAddr)
		return &emptypb.Empty{}, nil
	}

	go s.sendCommitToCollector(collectorAddr, commitMessage)

	return &emptypb.Empty{}, nil
}
