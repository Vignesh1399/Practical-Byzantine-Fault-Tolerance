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
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("Prepare from %s for (v=%d, n=%d)", request.ReplicaId, request.View, request.SequenceNumber))
	s.Mu.Unlock()
	s.Mu.RLock()
	log.Printf("[Node: %s] Received Prepare from %s for (v=%d, n=%d)", s.NodeId, request.ReplicaId, request.View, request.SequenceNumber)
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

	// Validate entry state: must be at least PrePrepared to process Prepare
	if entry.State < PrePrepared {
		log.Printf("[Node: %s] Rejecting Prepare: Entry n=%d has state %s, expected at least PrePrepared", s.NodeId, n, entry.State)
		return nil, fmt.Errorf("entry state %s is less than PrePrepared for Prepare", entry.State)
	}

	// SIMPLIFIED: Collect vote (ignore duplicates silently)
	collector := s.getOrCreatePrepareCollector(n)
	collector.mu.Lock()
	firstVote := len(collector.prepareVotes) == 0
	if _, exists := collector.prepareVotes[request.ReplicaId]; !exists {
		collector.prepareVotes[request.ReplicaId] = request
		log.Printf("[Primary %s] Received Prepare from %s for (v=%d, n=%d). Total prepares: %d\n", myNodeId, request.ReplicaId, v, n, len(collector.prepareVotes))
	}
	totalVotes := len(collector.prepareVotes)
	requiredVotes := len(peers) - f - 1
	totalReplicas := len(peers) - 1
	collector.mu.Unlock()

	// Start optimistic timer if this is the first vote (only for primary)
	s.Mu.RLock()
	isPrimary := s.State == Primary
	optimisticTimeout := s.OptimisticTimeout
	s.Mu.RUnlock()

	if isPrimary && firstVote {
		collector.mu.Lock()
		if collector.optimisticTimer == nil {
			log.Printf("[Primary %s] Starting optimistic timer for (v=%d, n=%d)", myNodeId, v, n)
			collector.optimisticTimer = time.AfterFunc(optimisticTimeout, func() {
				s.handleOptimisticTimeout(n, v)
			})
		}
		collector.mu.Unlock()
	}

	// Check if we should broadcast PrepareCertificate (normal path)
	// Only if we have 2f+1 votes and haven't taken optimistic path
	if isPrimary && totalVotes >= requiredVotes {
		collector.mu.Lock()
		tookOptimisticPath := collector.tookOptimisticPath
		optimisticTimeoutExpired := collector.optimisticTimeoutExpired
		collector.mu.Unlock()

		if !tookOptimisticPath && optimisticTimeoutExpired {
			// Normal path: have 2f+1 but not 3f+1 votes - broadcast PrepareCertificate
			log.Printf("[Primary %s] Normal path: Have %d votes (need %d for optimistic). Broadcasting PrepareCertificate", myNodeId, totalVotes, totalReplicas)

			// Attack: Crash - Primary doesn't change status to Prepared or broadcast PrepareCertificate
			if s.shouldCrash() {
				log.Printf("[Primary %s] ATTACK: Crash - not broadcasting PrepareCertificate", myNodeId)
				// return an error to the client
				return nil, fmt.Errorf("crash: not broadcasting PrepareCertificate")
			}

			// Create PrepareCertificate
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

			// Store in log entry and update state to Prepared (for primary itself)
			s.LogMu.Lock()
			currentEntry, ok := s.Log[n]
			if ok {
				currentEntry.PrepareCert = cert
				// Update state to Prepared immediately (for primary) to avoid race condition with incoming Commit votes
				if currentEntry.State < Prepared {
					currentEntry.State = Prepared
				}
			}
			s.Log[n] = currentEntry
			s.LogMu.Unlock()

			// Broadcast PrepareCertificate
			for _, peerAddr := range peers {
				if !s.shouldSendToInDark(peerAddr) {
					log.Printf("[Primary %s] ATTACK: InDark - not broadcasting PrepareCert to %s", myNodeId, peerAddr)
					continue
				}
				go s.broadcastPrepareCert(peerAddr, cert)
			}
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
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("BroadcastPrepareCert for (v=%d, n=%d)", cert.View, cert.SequenceNumber))
	s.Mu.Unlock()
	s.Mu.RLock()
	log.Printf("[Node: %s] Received PrepareCertificate for (v=%d, n=%d)", s.NodeId, cert.View, cert.SequenceNumber)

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

	// Validate entry state: must be at least PrePrepared to process PrepareCertificate
	if entry.State < PrePrepared {
		log.Printf("[Node %s] Rejecting BroadcastPrepareCert: Entry n=%d has state %s, expected at least PrePrepared", myNodeId, n, entry.State)
		return nil, fmt.Errorf("entry state %s is less than PrePrepared for PrepareCertificate", entry.State)
	}

	// verify digest and signature of prepare certificate
	for _, request := range cert.PrepareRequests {
		if !bytes.Equal(request.Digest, entryDigest) {
			return nil, fmt.Errorf("digest mismatch in PrepareRequest")
		}
		if !utils.VerifyPrepare(request, s.PublicKeys[request.ReplicaId]) {
			return nil, fmt.Errorf("invalid Prepare signature in PrepareRequest")
		}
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
	// Attack: Crash - Backup doesn't update status to Prepared or send Commit vote
	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not updating status to Prepared or sending Commit vote (backup)", myNodeId)
		s.LogMu.Unlock()
		s.Mu.Lock()
		s.stopRequestTimer()
		s.Mu.Unlock()
		return nil, fmt.Errorf("crash attack")
	}

	currentEntry.PrepareCert = cert
	// Only update state if current state is less than Prepared
	if currentEntry.State < Prepared {
		currentEntry.State = Prepared
	} else if currentEntry.State > Prepared {
		log.Printf("[Node %s] BroadcastPrepareCert: Entry n=%d already has state %s, not downgrading to Prepared", myNodeId, n, currentEntry.State)
	}
	// Save digest for use after releasing lock
	commitDigest := currentEntry.Digest
	s.Log[n] = currentEntry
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

func (s *PbftServer) handleOptimisticTimeout(n int64, v int64) {
	log.Printf("[Primary %s] Optimistic timeout expired for (v=%d, n=%d). Checking vote count to decide path", s.NodeId, v, n)

	// Get collector and check vote count
	s.PrepareCollectorsMu.Lock()
	collector, ok := s.PrepareCollectors[n]
	s.PrepareCollectorsMu.Unlock()

	if !ok {
		log.Printf("[Primary %s] Collector not found for (v=%d, n=%d)", s.NodeId, v, n)
		return
	}

	collector.mu.Lock()
	collector.optimisticTimeoutExpired = true
	if collector.optimisticTimer != nil {
		collector.optimisticTimer = nil // Timer already fired, no need to stop
	}
	totalVotes := len(collector.prepareVotes)
	collector.mu.Unlock()

	if s.shouldCrash() {
		log.Printf("[Primary %s] ATTACK: Crash - not broadcasting FastCommit", s.NodeId)
		return
	}

	s.Mu.RLock()
	peers := s.Peers
	myNodeId := s.NodeId
	isPrimary := s.State == Primary
	s.Mu.RUnlock()

	if !isPrimary {
		log.Printf("[Primary %s] Not primary anymore, skipping timeout handler", s.NodeId)
		return
	}

	totalReplicas := len(peers) - 1
	requiredVotes := len(peers) - s.F - 1

	// Get entry to access digest
	entry, ok := s.getLogEntry(n)
	if !ok {
		log.Printf("[Primary %s] Entry not found for (v=%d, n=%d)", s.NodeId, v, n)
		return
	}
	entryDigest := entry.Digest

	// Check if we have 3f+1 votes (optimistic path)
	if totalVotes >= totalReplicas {
		log.Printf("[Primary %s] Optimistic path: All %d replicas agreed (v=%d, n=%d). Broadcasting CommitCertificate directly", s.NodeId, totalReplicas, v, n)

		if s.shouldCrash() {
			log.Printf("[Primary %s] ATTACK: Crash - not broadcasting FastCommit", myNodeId)
			return
		}

		// Mark that we took the optimistic path
		collector.mu.Lock()
		collector.tookOptimisticPath = true
		collector.mu.Unlock()

		// Create CommitCertificate with empty CommitRequests (optimistic path indicator)
		prepareCert := &proto.PrepareCertificate{
			View:            v,
			SequenceNumber:  n,
			Digest:          entryDigest,
			PrepareRequests: []*proto.PrepareRequest{}, // Empty - indicates optimistic path
		}

		collector.mu.Lock()
		// current commit cert of primary as well
		prepareCert.PrepareRequests = append(prepareCert.PrepareRequests, &proto.PrepareRequest{
			View:           v,
			SequenceNumber: n,
			Digest:         entryDigest,
			ReplicaId:      myNodeId,
		})
		sig, err := utils.SignPrepare(prepareCert.PrepareRequests[len(prepareCert.PrepareRequests)-1], s.PrivateKey)
		if err != nil {
			log.Printf("[Primary %s] Failed to sign CommitRequest: %v", s.NodeId, err)
			return
		}
		prepareCert.PrepareRequests[len(prepareCert.PrepareRequests)-1].Signature = sig
		for _, vote := range collector.prepareVotes {
			prepareCert.PrepareRequests = append(prepareCert.PrepareRequests, &proto.PrepareRequest{
				View:           vote.View,
				SequenceNumber: vote.SequenceNumber,
				Digest:         vote.Digest,
				ReplicaId:      vote.ReplicaId,
				Signature:      vote.Signature,
			})
		}
		collector.mu.Unlock()

		// Broadcast CommitCertificate directly (optimistic path)
		for _, peerAddr := range peers {
			if !s.shouldSendToInDark(peerAddr) {
				log.Printf("[Primary %s] ATTACK: InDark - not broadcasting CommitCert (optimistic) to %s", s.NodeId, peerAddr)
				continue
			}
			go s.broadcastFastCommit(peerAddr, prepareCert)
		}

	} else if totalVotes >= requiredVotes {
		// Normal path: have 2f+1 but not 3f+1 votes - broadcast PrepareCertificate
		log.Printf("[Primary %s] Normal path: Have %d votes (need %d for optimistic). Broadcasting PrepareCertificate", s.NodeId, totalVotes, totalReplicas)

		// Attack: Crash - Primary doesn't change status to Prepared or broadcast PrepareCertificate
		if s.shouldCrash() {
			log.Printf("[Primary %s] ATTACK: Crash - not broadcasting PrepareCertificate", s.NodeId)
			return
		}

		// Create PrepareCertificate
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

		// Store in log entry and update state to Prepared (for primary itself)
		s.LogMu.Lock()
		currentEntry, ok := s.Log[n]
		if ok {
			currentEntry.PrepareCert = cert
			// Update state to Prepared immediately (for primary) to avoid race condition with incoming Commit votes
			if currentEntry.State < Prepared {
				currentEntry.State = Prepared
			}
		}
		s.Log[n] = currentEntry
		s.LogMu.Unlock()

		// Broadcast PrepareCertificate
		for _, peerAddr := range peers {
			if !s.shouldSendToInDark(peerAddr) {
				log.Printf("[Primary %s] ATTACK: InDark - not broadcasting PrepareCert to %s", s.NodeId, peerAddr)
				continue
			}
			go s.broadcastPrepareCert(peerAddr, cert)
		}
	} else {
		log.Printf("[Primary %s] Not enough votes yet: %d (need %d for normal path, %d for optimistic). Will wait for more votes", s.NodeId, totalVotes, requiredVotes, totalReplicas)
	}
}
