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

func (s *PbftServer) sendPrePrepare(peer string, request *proto.PrePrepareRequest) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()

	_, err := client.PrePrepare(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending PrePrepare to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) PrePrepare(ctx context.Context, request *proto.PrePrepareRequest) (*emptypb.Empty, error) {
	// Add to debug log
	s.Mu.Lock()
	s.DebugLog = append(s.DebugLog, fmt.Sprintf("PrePrepare for (v=%d, n=%d)", request.View, request.SequenceNumber))
	s.Mu.Unlock()

	s.Mu.RLock()
	log.Printf("[Node: %s] Received PrePrepare for (v=%d, n=%d)", s.NodeId, request.View, request.SequenceNumber)
	if IsDead(s.State) || s.State == ViewChanging || request.View != s.CurrentView {
		log.Printf("[Node: %s] Rejecting PrePrepare. State: %s, CurrentView: %d, RequestView: %d",
			s.NodeId, s.State, s.CurrentView, request.View)
		s.Mu.RUnlock()
		return nil, fmt.Errorf("[Node: %s] Invalid state or view", s.NodeId)
	}

	currentView := s.CurrentView
	peers := s.Peers
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	// Check if sequence number is within acceptable window (k = 60)
	s.ExecMu.Lock()
	const k = 60
	lastExecSeq := s.LastExecSeq
	if request.SequenceNumber > k+lastExecSeq {
		log.Printf("[Node: %s] Rejecting PrePrepare: sequence number %d exceeds limit (k=%d, LastExecSeq=%d, max=%d)", myNodeId, request.SequenceNumber, k, lastExecSeq, k+lastExecSeq)
		s.ExecMu.Unlock()
		return nil, fmt.Errorf("[Node: %s] sequence number %d exceeds limit (k=%d, LastExecSeq=%d)", myNodeId, request.SequenceNumber, k, lastExecSeq)
	}
	s.ExecMu.Unlock()

	primaryNode := peers[int(currentView)%len(peers)]
	primaryPubKey, ok := s.PublicKeys[primaryNode]
	if !ok {
		return nil, fmt.Errorf("unknown primary")
	}

	if !utils.VerifyPrePrepare(request, primaryPubKey) {
		return nil, fmt.Errorf("invalid primary signature")
	}

	requestDigest := utils.Digest(request.Request)
	if !bytes.Equal(requestDigest, request.Digest) {
		return nil, fmt.Errorf("digests mismatch")
	}

	// Check if entry already exists and preserve higher state (grab write lock to prevent race)
	s.LogMu.Lock()
	existingEntry, exists := s.Log[request.SequenceNumber]
	if exists && existingEntry.State > PrePrepared {
		// Don't downgrade state - entry already has higher state
		log.Printf("[Node: %s] PrePrepare: Entry n=%d already has state %s, not downgrading to PrePrepared", myNodeId, request.SequenceNumber, existingEntry.State)
		// Update PrePrepare but keep existing state and certificates
		existingEntry.PrePrepare = request
		// Preserve existing certificates and other fields
		s.Log[request.SequenceNumber] = existingEntry
	} else {
		// Create new entry
		entry := NewPbftLogEntry(request.SequenceNumber, request.View, request.Request, request.Digest)
		if !exists {
			entry.State = PrePrepared
		} else {
			// Preserve higher state if it exists
			if existingEntry.State > PrePrepared {
				entry.State = existingEntry.State
				// Preserve existing certificates if they exist
				if existingEntry.PrepareCert != nil {
					entry.PrepareCert = existingEntry.PrepareCert
				}
				if existingEntry.CommitCert != nil {
					entry.CommitCert = existingEntry.CommitCert
				}
			} else {
				entry.State = PrePrepared
			}
		}
		entry.PrePrepare = request
		s.Log[request.SequenceNumber] = entry
	}
	s.LogMu.Unlock()

	log.Printf("[Node: %s] Received PrePrepare (v=%d, n=%d)\n", myNodeId, request.View, request.SequenceNumber)

	s.Mu.Lock()
	// Update sequence number during reproposal
	s.SequenceNumber = max(s.SequenceNumber, request.SequenceNumber)
	s.Mu.Unlock()

	s.Mu.RLock()
	myPrivateKey := s.PrivateKey
	s.Mu.RUnlock()

	// Attack: Crash - Backup doesn't send Prepare messages
	if s.shouldCrash() {
		log.Printf("[Node %s] ATTACK: Crash - not sending Prepare message (backup)", myNodeId)
		s.Mu.Lock()
		s.stopRequestTimer()
		s.Mu.Unlock()
		return &emptypb.Empty{}, nil
	}

	// Always send Prepare vote
	prepareMessage := &proto.PrepareRequest{
		View:           request.View,
		SequenceNumber: request.SequenceNumber,
		Digest:         request.Digest,
		ReplicaId:      myNodeId,
	}

	// Attack: Invalid Signature
	if s.shouldInvalidSignature() {
		prepareMessage.Signature = []byte("invalid_signature")
		log.Printf("[Node %s] ATTACK: InvalidSignature - sending invalid Prepare signature", myNodeId)
	} else {
		sig, err := utils.SignPrepare(prepareMessage, myPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to sign Prepare: %w", err)
		}
		prepareMessage.Signature = sig
	}

	collectorAddr := peers[int(request.View)%len(peers)]

	// Attack: In-Dark - don't send to certain nodes
	if !s.shouldSendToInDark(collectorAddr) {
		log.Printf("[Node %s] ATTACK: InDark - not sending Prepare to %s", myNodeId, collectorAddr)
		return &emptypb.Empty{}, nil
	}

	go s.sendPrepareToCollector(collectorAddr, prepareMessage)
	log.Printf("[Node: %s] Sending prepare to %s", myNodeId, collectorAddr)

	return &emptypb.Empty{}, nil
}
