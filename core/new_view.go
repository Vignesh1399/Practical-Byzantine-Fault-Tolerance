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

func (s *PbftServer) startViewChange() {
	s.Mu.Lock()

	log.Printf("[Node %s] In startView change stop request timer", s.NodeId)
	s.stopRequestTimer()
	log.Printf("[Node %s] In startView change stop new view timer", s.NodeId)
	s.stopNewViewTimer()

	targetView := s.CurrentView + 1
	s.State = ViewChanging
	s.CurrentView = targetView

	log.Printf("[Node %s] STARTING VIEW CHANGE for v=%d", s.NodeId, targetView)
	myNodeId := s.NodeId
	myPrivateKey := s.PrivateKey
	peers := s.Peers
	s.LogMu.RLock()
	var proofs []*proto.PreparedProof

	for _, entry := range s.Log {
		if entry.State >= Prepared && entry.PrePrepare != nil && entry.PrepareCert != nil {
			proofs = append(proofs, &proto.PreparedProof{
				PrePrepare:  entry.PrePrepare,
				PrepareCert: entry.PrepareCert,
			})
		}
	}
	s.LogMu.RUnlock()
	s.Mu.Unlock()

	proofDigest := utils.HashPreparedProofSet(proofs)

	viewChangeMsg := &proto.ViewChangeRequest{
		View:           targetView,
		ReplicaId:      myNodeId,
		PreparedProofs: proofs,
		ProofDigest:    proofDigest,
	}
	sig, err := utils.SignViewChange(viewChangeMsg, myPrivateKey)
	if err != nil {
		log.Printf("[Node %s] Failed to sign ViewChange: %v", myNodeId, err)
		return
	}
	viewChangeMsg.Signature = sig

	// Broadcast to all peers
	for _, peer := range peers {
		// Attack: In-Dark - don't send to certain nodes
		if !s.shouldSendToInDark(peer) {
			log.Printf("[Node %s] ATTACK: InDark - not sending ViewChange to %s", myNodeId, peer)
			continue
		}
		go s.broadcastViewChange(peer, viewChangeMsg)
	}

}

func (s *PbftServer) broadcastViewChange(peer string, msg *proto.ViewChangeRequest) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.ViewChange(ctx, msg)
	if err != nil {
		log.Printf("[Node: %s] Error sending ViewChange to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) ViewChange(ctx context.Context, request *proto.ViewChangeRequest) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("ViewChange from %s for (v=%d)", request.ReplicaId, request.View))
	s.Mu.Unlock()
	s.Mu.RLock()
	v := request.View
	log.Printf("[Node %s] Received ViewChange from %s for v=%d (My View: %d, State: %s)", s.NodeId, request.ReplicaId, v, s.CurrentView, s.State)

	if IsDead(s.State) {
		nodeId := s.NodeId
		s.Mu.RUnlock()
		return nil, fmt.Errorf("node %s is dead", nodeId)
	}

	if v < s.CurrentView {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("old view change msg")
	}
	s.Mu.RUnlock()

	if v > s.CurrentView {
		s.Mu.Lock()

		if v > s.CurrentView {
			s.Mu.Unlock()
			s.startViewChange()
		} else {
			s.Mu.Unlock()
		}

		return nil, fmt.Errorf("node is behind")
	}
	s.Mu.RLock()
	if s.State != ViewChanging {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("not in view changing state")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	replicaPubKey, ok := s.PublicKeys[request.ReplicaId]
	if !ok {
		return nil, fmt.Errorf("unknown replica")
	}
	if !utils.VerifyViewChange(request, replicaPubKey) {
		return nil, fmt.Errorf("invalid signature")
	}
	calculatedDigest := utils.HashPreparedProofSet(request.PreparedProofs)
	if !bytes.Equal(calculatedDigest, request.GetProofDigest()) {
		return nil, fmt.Errorf("invalid proof digest, p-set mismatch")
	}

	collector := s.getOrCreateViewChangeCollector(v)
	collector.mu.Lock()
	_, exists := collector.votes[request.ReplicaId]
	if exists {
		collector.mu.Unlock()
		return &emptypb.Empty{}, nil
	}
	collector.votes[request.ReplicaId] = request
	totalVotes := len(collector.votes)

	// Make a copy of the votes map to avoid concurrent map errors
	collector_votes := make(map[string]*proto.ViewChangeRequest)
	for k, v := range collector.votes {
		collector_votes[k] = v
	}
	collector.mu.Unlock()

	log.Printf("[Node %s] Collected %d ViewChange votes for v=%d", myNodeId, totalVotes, v)
	requiredVotes := 2*f + 1
	newPrimary := peers[int(v)%len(peers)]

	if totalVotes == requiredVotes {
		log.Printf("[Node %s] Got ViewChange quorum (2f+1) for v=%d", myNodeId, v)
		s.Mu.Lock()
		log.Printf("[Node %s] Starting new-view timer for v=%d", myNodeId, v)
		s.startNewViewTimer(v)
		s.Mu.Unlock()

		if myNodeId == newPrimary {
			// Attack: Crash - Primary doesn't send NewView message during view change
			if s.shouldCrash() {
				log.Printf("[Node %s] ATTACK: Crash - not sending NewView message (primary)", myNodeId)
				return &emptypb.Empty{}, nil
			}
			go s.sendNewView(v, collector_votes)
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) validatePreparedProof(proof *proto.PreparedProof) bool {
	if proof == nil || proof.PrePrepare == nil || proof.PrepareCert == nil {
		return false
	}
	return bytes.Equal(proof.PrePrepare.Digest, proof.PrepareCert.Digest)
}

func (s *PbftServer) sendNewView(v int64, votes map[string]*proto.ViewChangeRequest) {
	s.ExecMu.Lock()
	s.Mu.Lock()
	myNodeId := s.NodeId
	myPrivateKey := s.PrivateKey
	peers := s.Peers

	log.Printf("[Node %s] I am the new Primary for v=%d. Sending NewView.", myNodeId, v)

	reproposalMap := make(map[int64]*proto.PrePrepareRequest)
	maxPreparedS := s.LastExecSeq
	s.ExecMu.Unlock()

	for _, votes := range votes {
		for _, proof := range votes.PreparedProofs {
			if !s.validatePreparedProof(proof) {
				continue
			}
			n := proof.PrePrepare.SequenceNumber
			if n > maxPreparedS {
				maxPreparedS = n
			}

			existing, ok := reproposalMap[n]
			if !ok || proof.PrePrepare.View > existing.View {
				reproposalMap[n] = proof.PrePrepare
			}
		}
	}

	maxS := maxPreparedS
	log.Printf("[Primary %s] Collected PreparedProofs: maxPreparedS=%d, reproposalMap has %d entries", myNodeId, maxPreparedS, len(reproposalMap))
	// s.LogMu.RLock()
	// for n := range s.Log {
	// 	if n > maxS {
	// 		maxS = n
	// 	}
	// }
	// s.LogMu.RUnlock()

	var reproposalSet []*proto.PrePrepareRequest

	for n := 1; n <= int(maxS); n++ {
		var newPrePrepare *proto.PrePrepareRequest

		prePrepare, wasPrepared := reproposalMap[int64(n)]

		if wasPrepared {
			newPrePrepare = &proto.PrePrepareRequest{
				View:           v,
				SequenceNumber: int64(n),
				Digest:         prePrepare.Digest,
				Request:        prePrepare.Request,
			}
			log.Printf("[Primary %s] Creating re-proposal for prepared request (v=%d, n=%d, client=%s)", myNodeId, v, n, prePrepare.Request.ClientId)
		} else {
			nullReq := &proto.Request{ClientId: "null", Timestamp: 0}
			nullDigest := utils.Digest(nullReq)
			newPrePrepare = &proto.PrePrepareRequest{
				View:           v,
				SequenceNumber: int64(n),
				Digest:         nullDigest,
				Request:        nullReq,
			}
			log.Printf("[Primary %s] Creating NULL re-proposal for gap (v=%d, n=%d)", myNodeId, v, n)
		}

		sig, err := utils.SignPrePrepare(newPrePrepare, myPrivateKey)
		if err != nil {
			log.Printf("[Node %s] Failed to sign re-proposal for n=%d: %v", myNodeId, n, err)
			continue
		}
		newPrePrepare.Signature = sig
		reproposalSet = append(reproposalSet, newPrePrepare)
	}

	nullCount := 0
	for _, pp := range reproposalSet {
		if pp.Request.ClientId == "null" {
			nullCount++
		}
	}
	log.Printf("[Primary %s] Created reproposal set: %d total (including %d NULL requests for gaps)", myNodeId, len(reproposalSet), nullCount)

	osetDigest := utils.HashReproposalSet(reproposalSet)

	newViewMsg := &proto.NewViewRequest{
		View:          v,
		ReplicaId:     myNodeId,
		OsetDigest:    osetDigest,
		ReproposalSet: reproposalSet,
	}
	for _, vote := range votes {
		newViewMsg.ViewChangeRequests = append(newViewMsg.ViewChangeRequests, vote)
	}

	sig, err := utils.SignNewView(newViewMsg, myPrivateKey)
	if err != nil {
		log.Printf("[Node %s] Failed to sign NewView: %v", myNodeId, err)
		return
	}
	newViewMsg.Signature = sig
	s.Mu.Unlock()

	for _, peer := range peers {
		// Attack: In-Dark - don't send to certain nodes
		if !s.shouldSendToInDark(peer) {
			log.Printf("[Primary %s] ATTACK: InDark - not sending NewView to %s", myNodeId, peer)
			continue
		}
		go s.sendNewViewToPeer(peer, newViewMsg)
	}
}

func (s *PbftServer) sendNewViewToPeer(peer string, msg *proto.NewViewRequest) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := client.NewView(ctx, msg)
	if err != nil {
		log.Printf("[Node: %s] Error sending NewView to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) NewView(ctx context.Context, request *proto.NewViewRequest) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	new_view_string := fmt.Sprintf("NewView from %s for (v=%d), view change requests: %d\n", request.ReplicaId, request.View, len(request.ViewChangeRequests))
	for _, viewChangeRequest := range request.ViewChangeRequests {
		new_view_string += fmt.Sprintf("ViewChangeRequest from %s for (v=%d)\n", viewChangeRequest.ReplicaId, viewChangeRequest.View)
		for _, proof := range viewChangeRequest.PreparedProofs {
			new_view_string += fmt.Sprintf("PrePrepare for client %s for view %d and sequence number %d\n", proof.PrePrepare.Request.ClientId, proof.PrePrepare.View, proof.PrePrepare.SequenceNumber)
			prepare_requests := proof.PrepareCert.PrepareRequests
			for _, prepare_request := range prepare_requests {
				new_view_string += fmt.Sprintf("Prepare for view %d and sequence number %d from replica %s\n", prepare_request.View, prepare_request.SequenceNumber, prepare_request.ReplicaId)
			}
		}
	}
	s.DebugNewView = append(s.DebugNewView, new_view_string)

	s.DebugLog = append(s.DebugLog, fmt.Sprintf("NewView from %s for (v=%d)", request.ReplicaId, request.View))
	log.Printf("[Node %s] NEW-VIEW Stopping new view timer", s.NodeId)
	s.stopNewViewTimer()
	log.Printf("[Node %s] NEW-VIEW Stopping request timer", s.NodeId)
	s.stopRequestTimer()
	s.Mu.Unlock()
	s.Mu.RLock()
	v := request.View
	log.Printf("[Node %s] Received NewView from %s for v=%d", s.NodeId, request.ReplicaId, v)

	if IsDead(s.State) {
		nodeId := s.NodeId
		s.Mu.RUnlock()
		return nil, fmt.Errorf("node %s is dead", nodeId)
	}

	if v < s.CurrentView || (v == s.CurrentView && s.State != ViewChanging) {
		s.Mu.RUnlock()
		return nil, fmt.Errorf("invalid new view message")
	}

	peers := s.Peers
	f := s.F
	myNodeId := s.NodeId
	myPrivateKey := s.PrivateKey
	s.Mu.RUnlock()

	expectedPrimary := peers[int(v)%len(peers)]
	if request.ReplicaId != expectedPrimary {
		return nil, fmt.Errorf("wrong primary for new view")
	}

	primaryPubKey, ok := s.PublicKeys[expectedPrimary]
	if !ok {
		return nil, fmt.Errorf("unknown primary")
	}
	if !utils.VerifyNewView(request, primaryPubKey) {
		return nil, fmt.Errorf("invalid new view signature")
	}
	requiredVotes := 2*f + 1
	if len(request.ViewChangeRequests) < requiredVotes {
		return nil, fmt.Errorf("insufficient view change proofs")
	}

	calculatedDigest := utils.HashReproposalSet(request.ReproposalSet)
	if !bytes.Equal(calculatedDigest, request.GetOsetDigest()) {
		return nil, fmt.Errorf("invalid o-set digest, re-proposals mismatch")
	}

	log.Printf("[Node %s] NewView O-set OK. Processing %d re-proposals.", myNodeId, len(request.ReproposalSet))

	// Erase log of all nodes - clear the entire log before processing reproposals
	// s.LogMu.Lock()
	// log.Printf("[Node %s] Erasing log before processing NewView reproposals (clearing %d entries)", myNodeId, len(s.Log))
	// s.Log = make(map[int64]*PbftLogEntry)
	// s.LogMu.Unlock()

	// Also clear vote collectors since we're starting fresh
	s.PrepareCollectorsMu.Lock()
	log.Printf("[Node %s] Erasing PrepareCollectors (clearing %d collectors)", myNodeId, len(s.PrepareCollectors))
	s.PrepareCollectors = make(map[int64]*VoteCollector)
	s.PrepareCollectorsMu.Unlock()

	s.CommitCollectorsMu.Lock()
	log.Printf("[Node %s] Erasing CommitCollectors (clearing %d collectors)", myNodeId, len(s.CommitCollectors))
	s.CommitCollectors = make(map[int64]*VoteCollector)
	s.CommitCollectorsMu.Unlock()

	// Calculate max reproposal sequence number Before changing state, preven conflict with client requests
	maxReproposalSeq := int64(0)
	for _, pp := range request.ReproposalSet {
		if pp.SequenceNumber > maxReproposalSeq {
			maxReproposalSeq = pp.SequenceNumber
		}
	}

	// Update SequenceNumber Before changing state to Primary
	// This ensures any new ClientRequest will get a sequence number higher than reproposals
	// Also ensure SequenceNumber is at least LastExecSeq, already executed don't need reproposal
	s.ExecMu.Lock()
	minSeqNumber := s.LastExecSeq
	s.ExecMu.Unlock()
	if maxReproposalSeq > minSeqNumber {
		minSeqNumber = maxReproposalSeq
	}

	s.Mu.Lock()
	log.Printf("[Node %s] NEW-VIEW Updating SequenceNumber from %d to %d (LastExecSeq=%d, max reproposal=%d)", s.NodeId, s.SequenceNumber, minSeqNumber, s.LastExecSeq, maxReproposalSeq)
	s.SequenceNumber = minSeqNumber

	if myNodeId == expectedPrimary {
		s.State = Primary
	} else {
		s.State = Backup
	}
	s.CurrentView = v
	log.Printf("[Node %s] Accepted NEW-VIEW for v=%d. State is now %s.", myNodeId, v, s.State)
	s.Mu.Unlock()

	// Now process reproposals - state is already set and SequenceNumber is updated
	collectorAddr := peers[int(v)%len(peers)]

	// SIMPLIFIED: Update/create entries for reproposals (don't delete to avoid race with incoming certs)
	for _, pp := range request.ReproposalSet {
		if !utils.VerifyPrePrepare(pp, primaryPubKey) {
			log.Printf("[Node %s] Invalid PrePrepare signature in NewView for n=%d", myNodeId, pp.SequenceNumber)
			continue
		}

		// Collectors are already cleared above, no need to delete individual entries
		// Create/update log entry from reproposal (overwrites if exists)
		if pp.Request.ClientId == "null" {
			log.Printf("[Node %s] Processing NULL re-proposal for gap (v=%d, n=%d)", myNodeId, pp.View, pp.SequenceNumber)
		} else {
			log.Printf("[Node %s] Processing re-proposal for prepared request (v=%d, n=%d, client=%s)", myNodeId, pp.View, pp.SequenceNumber, pp.Request.ClientId)
		}

		// Create new log entry from reproposal (log was cleared above, so always create new)
		s.LogMu.Lock()
		newEntry := NewPbftLogEntry(pp.SequenceNumber, pp.View, pp.Request, pp.Digest)
		newEntry.State = PrePrepared
		newEntry.PrePrepare = pp
		s.Log[pp.SequenceNumber] = newEntry
		s.LogMu.Unlock()

		// Send Prepare vote to primary
		prepareMessage := &proto.PrepareRequest{
			View:           pp.View,
			SequenceNumber: pp.SequenceNumber,
			Digest:         pp.Digest,
			ReplicaId:      myNodeId,
		}
		sig, err := utils.SignPrepare(prepareMessage, myPrivateKey)
		if err != nil {
			log.Printf("[Node %s] Failed to sign Prepare for re-proposal n=%d: %v", myNodeId, pp.SequenceNumber, err)
			continue
		}
		prepareMessage.Signature = sig

		// Send Prepare vote synchronously to avoid race conditions
		// (ensures primary processes reproposals in order)
		go s.sendPrepareToCollector(collectorAddr, prepareMessage)
	}

	// Start request timer for backups only if there are pending requests that need progress
	s.ExecMu.Lock()
	lastExecSeq := s.LastExecSeq
	s.ExecMu.Unlock()

	// Check if there are pending requests (log entries > LastExecSeq that aren't Executed)
	hasPending := false
	s.LogMu.RLock()
	for seq, entry := range s.Log {
		if seq > lastExecSeq && entry.State < Executed {
			hasPending = true
			break
		}
	}
	s.LogMu.RUnlock()

	s.Mu.Lock()
	if s.State == Backup && s.requestTimer == nil && hasPending {
		log.Printf("[Node %s] NewView reproposals processing- starting request timer for Backup state (has pending requests)", s.NodeId)
		s.startRequestTimer()
	} else if s.State == Backup && !hasPending {
		log.Printf("[Node %s] NewView reproposals processing complete - no pending requests, not starting timer", s.NodeId)
	}
	s.Mu.Unlock()

	return &emptypb.Empty{}, nil

}
