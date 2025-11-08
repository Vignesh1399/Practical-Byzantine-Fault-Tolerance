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

func (s *PbftServer) broadcastFastCommit(peer string, prepareCert *proto.PrepareCertificate) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.BroadcastFastCommit(ctx, prepareCert)
	if err != nil {
		log.Printf("[Node: %s] Error broadcasting FastCommit to %s: %v", s.NodeId, peer, err)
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
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("Commit request from %s for (v=%d, n=%d)", request.ReplicaId, request.View, request.SequenceNumber))
	s.Mu.Unlock()
	s.Mu.RLock()
	// log received with node seq, view, state replica id
	log.Printf("[Node: %s] Received Commit from %s for (v=%d, n=%d)", s.NodeId, request.ReplicaId, request.View, request.SequenceNumber)
	if IsDead(s.State) || s.State == ViewChanging || request.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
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

	// Validate entry state: must be at least Prepared to process Commit
	if entry.State < Prepared {
		log.Printf("[Node: %s] Rejecting Commit: Entry n=%d has state %s, expected at least Prepared", myNodeId, n, entry.State)
		return nil, fmt.Errorf("entry state %s is less than Prepared for Commit", entry.State)
	}

	// SIMPLIFIED: Collect vote (ignore duplicates silently)
	collector := s.getOrCreateCommitCollector(n)
	collector.mu.Lock()
	if _, exists := collector.commitVotes[request.ReplicaId]; !exists {
		collector.commitVotes[request.ReplicaId] = request
		log.Printf("[Primary %s] Received Commit from %s for (v=%d, n=%d). Total commits: %d\n", myNodeId, request.ReplicaId, v, n, len(collector.commitVotes))
	}
	totalVotes := len(collector.commitVotes)
	collector.mu.Unlock()

	// SIMPLIFIED: Check quorum and broadcast certificate (always broadcast if quorum reached)
	requiredVotes := len(peers) - f
	if totalVotes >= requiredVotes {
		// Always create and broadcast certificate when quorum is reached
		// Get entry digest (read-only check)
		entryDigest := entry.Digest

		collector.mu.Lock()
		cert := &proto.CommitCertificate{
			View:           v,
			SequenceNumber: n,
			Digest:         entryDigest,
		}
		for _, vote := range collector.commitVotes {
			cert.CommitRequests = append(cert.CommitRequests, vote)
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
		currentEntry.CommitCert = cert
		// Only update state if current state is less than Committed
		if currentEntry.State < Committed {
			currentEntry.State = Committed
		} else if currentEntry.State > Committed {
			log.Printf("[Primary %s] Commit: Entry n=%d already has state %s, not downgrading to Committed", myNodeId, n, currentEntry.State)
		}
		s.Log[n] = currentEntry
		s.LogMu.Unlock()

		log.Printf("[Primary %s] Commit Quorum (v=%d, n=%d). Broadcasting CommitCertificate", myNodeId, v, n)

		for _, peerAddr := range peers {
			// Attack: In-Dark - don't send to certain nodes
			if !s.shouldSendToInDark(peerAddr) {
				log.Printf("[Primary %s] ATTACK: InDark - not broadcasting CommitCert to %s", myNodeId, peerAddr)
				continue
			}
			go s.broadcastCommitCert(peerAddr, cert)
		}
	}

	return &emptypb.Empty{}, nil
}

func (s *PbftServer) BroadcastCommitCert(ctx context.Context, cert *proto.CommitCertificate) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("BroadcastCommitCert for (v=%d, n=%d)", cert.View, cert.SequenceNumber))
	s.Mu.Unlock()
	s.Mu.RLock()
	log.Printf("[Node: %s] Received CommitCertificate for (v=%d, n=%d)", s.NodeId, cert.View, cert.SequenceNumber)
	if IsDead(s.State) || s.State == ViewChanging || cert.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	myNodeId := s.NodeId
	peers := s.Peers
	s.Mu.RUnlock()

	n := cert.SequenceNumber
	v := cert.View

	// Validate entry exists and get digest (read-only check)
	entry, ok := s.getLogEntry(n)
	if !ok {
		log.Printf("[Node %s] No log entry %d CommitCert", myNodeId, n)
		return nil, fmt.Errorf("no pre-prepare %d", n)
	}
	entryDigest := entry.Digest
	if !bytes.Equal(entryDigest, cert.Digest) {
		return nil, fmt.Errorf("digest mismatch in CommitCert")
	}

	// Normal path: validate CommitCertificate has enough Commit votes
	requiredVotes := len(peers) - s.F
	if len(cert.CommitRequests) < requiredVotes {
		return nil, fmt.Errorf("insufficient commit votes in certificate")
	}

	// verify digest and signature of commit certificate
	for _, request := range cert.CommitRequests {
		if !bytes.Equal(request.Digest, entryDigest) {
			return nil, fmt.Errorf("digest mismatch in CommitRequest")
		}
		if !utils.VerifyCommit(request, s.PublicKeys[request.ReplicaId]) {
			return nil, fmt.Errorf("invalid Commit signature in CommitRequest")
		}
	}

	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not accepting FastCommit", s.NodeId)
		s.Mu.Lock()
		s.stopRequestTimer()
		s.Mu.Unlock()
		return nil, fmt.Errorf("crash attack")
	}

	// Re-get entry with write lock to ensure we modify the current entry in map
	s.LogMu.Lock()
	currentEntry, ok := s.Log[n]
	if !ok {
		s.LogMu.Unlock()
		log.Printf("[Node %s] Entry %d disappeared during CommitCert processing", myNodeId, n)
		return nil, fmt.Errorf("entry disappeared")
	}
	if !bytes.Equal(currentEntry.Digest, entryDigest) {
		s.LogMu.Unlock()
		return nil, fmt.Errorf("entry digest changed during CommitCert processing")
	}
	currentEntry.CommitCert = cert
	// Only update state if current state is less than Committed
	if currentEntry.State < Committed {
		currentEntry.State = Committed
	} else if currentEntry.State > Committed {
		log.Printf("[Node %s] BroadcastCommitCert: Entry n=%d already has state %s, not downgrading to Committed", myNodeId, n, currentEntry.State)
	}
	s.Log[n] = currentEntry
	s.LogMu.Unlock()

	log.Printf("[Node %s] Commit Certificate OK (v=%d, n=%d)", myNodeId, v, n)

	// SIMPLIFIED: Trigger execution (timer will be stopped after execution)
	s.ExecMu.Lock()
	s.tryExecutePending()
	s.ExecMu.Unlock()

	return &emptypb.Empty{}, nil
}

func (s *PbftServer) BroadcastFastCommit(ctx context.Context, prepareCert *proto.PrepareCertificate) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("BroadcastFastCommit for (v=%d, n=%d)", prepareCert.View, prepareCert.SequenceNumber))
	s.Mu.Unlock()
	s.Mu.RLock()
	log.Printf("[Node: %s] Received FastCommit for (v=%d, n=%d)", s.NodeId, prepareCert.View, prepareCert.SequenceNumber)
	if IsDead(s.State) || s.State == ViewChanging || prepareCert.View != s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid state/view")
	}

	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not accepting FastCommit", s.NodeId)
		s.Mu.RUnlock()
		s.Mu.Lock()
		s.stopRequestTimer()
		s.Mu.Unlock()
		return nil, fmt.Errorf("crash attack")
	}

	myNodeId := s.NodeId
	peers := s.Peers
	s.Mu.RUnlock()

	n := prepareCert.SequenceNumber
	v := prepareCert.View

	// Validate entry exists and get digest (read-only check)
	entry, ok := s.getLogEntry(n)
	if !ok {
		log.Printf("[Node %s] No log entry %d for FastCommit", myNodeId, n)
		return nil, fmt.Errorf("no log entry for n=%d", n)
	}
	entryDigest := entry.Digest
	if !bytes.Equal(entryDigest, prepareCert.Digest) {
		return nil, fmt.Errorf("digest mismatch in PrepareCert")
	}

	// Validate entry state: must be at least PrePrepared for fast commit
	if entry.State < PrePrepared {
		log.Printf("[Node %s] Rejecting BroadcastFastCommit: Entry n=%d has state %s, expected at least PrePrepared", myNodeId, n, entry.State)
		return nil, fmt.Errorf("entry state %s is less than PrePrepared for FastCommit", entry.State)
	}

	// Verify PrepareCertificate has 3f+1 votes (required for fast commit/optimistic path)
	totalReplicas := len(peers)
	if len(prepareCert.PrepareRequests) < totalReplicas {
		return nil, fmt.Errorf("insufficient prepare votes in fast commit: got %d, need %d", len(prepareCert.PrepareRequests), totalReplicas)
	}

	// Verify each Prepare vote signature
	for _, prepareReq := range prepareCert.PrepareRequests {
		replicaPubKey, ok := s.PublicKeys[prepareReq.ReplicaId]
		if !ok {
			return nil, fmt.Errorf("unknown replica %s in PrepareCertificate", prepareReq.ReplicaId)
		}
		if !utils.VerifyPrepare(prepareReq, replicaPubKey) {
			return nil, fmt.Errorf("invalid Prepare signature from replica %s", prepareReq.ReplicaId)
		}
		if !bytes.Equal(entryDigest, prepareReq.Digest) {
			return nil, fmt.Errorf("digest mismatch in Prepare vote from replica %s", prepareReq.ReplicaId)
		}
		if prepareReq.View != v || prepareReq.SequenceNumber != n {
			return nil, fmt.Errorf("view/sequence mismatch in Prepare vote from replica %s", prepareReq.ReplicaId)
		}
	}

	// Re-get entry with write lock to ensure we modify the current entry in map
	s.LogMu.Lock()
	currentEntry, ok := s.Log[n]
	if !ok {
		s.LogMu.Unlock()
		log.Printf("[Node %s] Entry %d disappeared during FastCommit processing", myNodeId, n)
		return nil, fmt.Errorf("entry disappeared")
	}
	if !bytes.Equal(currentEntry.Digest, entryDigest) {
		s.LogMu.Unlock()
		return nil, fmt.Errorf("entry digest changed during FastCommit processing")
	}
	currentEntry.PrepareCert = prepareCert

	// Create CommitCertificate with empty CommitRequests (indicates fast commit/optimistic path)
	commitCert := &proto.CommitCertificate{
		View:           v,
		SequenceNumber: n,
		Digest:         entryDigest,
		CommitRequests: []*proto.CommitRequest{}, // Empty - indicates fast commit path
	}
	currentEntry.CommitCert = commitCert

	// Only update state if current state is less than Committed
	if currentEntry.State < Committed {
		currentEntry.State = Committed
	} else if currentEntry.State > Committed {
		log.Printf("[Node %s] BroadcastFastCommit: Entry n=%d already has state %s, not downgrading to Committed", myNodeId, n, currentEntry.State)
	}
	s.Log[n] = currentEntry
	s.LogMu.Unlock()

	log.Printf("[Node %s] Fast Commit OK (v=%d, n=%d) - using PrepareCertificate with %d votes", myNodeId, v, n, len(prepareCert.PrepareRequests))

	// SIMPLIFIED: Trigger execution (fast commit skips normal Commit phase)
	s.ExecMu.Lock()
	s.tryExecutePending()
	s.ExecMu.Unlock()

	return &emptypb.Empty{}, nil
}

func (s *PbftServer) tryExecutePending() {
	for {
		s.Mu.RLock()
		nextSeq := s.LastExecSeq + 1
		s.Mu.RUnlock()

		entry, ok := s.getLogEntry(nextSeq)

		s.LogMu.Lock()
		for i := nextSeq - 1; i >= 1; i-- {
			previousEntry, ok := s.Log[i]
			if ok {
				previousEntry.State = Executed
				s.Log[i] = previousEntry
			}
		}
		s.LogMu.Unlock()

		if !ok {
			return
		}

		s.LogMu.RLock()
		entryState := entry.State

		// Validate entry state: must be at least Committed to execute
		if entryState < Committed {
			s.LogMu.RUnlock()
			log.Printf("[Node: %s] Cannot execute seq %d: Entry has state %s, expected at least Committed", s.NodeId, nextSeq, entryState)
			return
		}

		request := entry.Request
		s.LogMu.RUnlock()

		result, message, err := s.executeTransaction(context.Background(), nextSeq, request)
		if err != nil {
			log.Printf("[Node: %s] Error executing seq %d: %v", s.NodeId, nextSeq, err)
			return
		}

		s.Mu.Lock()
		s.LastExecSeq = nextSeq
		s.Mu.Unlock()

		// Update log entry state to Executed (grab write lock to prevent race)
		s.LogMu.Lock()
		currentEntry, ok := s.Log[nextSeq]
		if ok {
			currentEntry.State = Executed
			s.Log[nextSeq] = currentEntry
		}
		s.LogMu.Unlock()

		log.Printf("[Node: %s] Executed seq %d. Result: %v, Message: %s", s.NodeId, nextSeq, result, message)

		// Stop request timer after successful execution (shows progress)
		s.Mu.Lock()
		if s.requestTimer != nil {
			s.stopRequestTimer()
		}
		// if pending requests are not executed, start request timer
		if s.LastExecSeq < s.SequenceNumber && s.State == Backup {
			s.startRequestTimer()
		}
		s.Mu.Unlock()

		// Send reply to client (skip for null requests) - only after execution
		if request.ClientId != "null" {
			go s.sendReplyToClient(request, result, message)
		}
	}
}
