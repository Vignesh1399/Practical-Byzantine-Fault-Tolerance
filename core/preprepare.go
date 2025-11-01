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
	s.Mu.RLock()
	//log.Println("PrePrepare grabbing lock")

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

	_, exists := s.getLogEntry(request.SequenceNumber)
	if exists {
		log.Printf("[Node: %s] Already received PrePrepare for (v=%d, n=%d)", myNodeId, request.View, request.SequenceNumber)
		s.Mu.Lock()
		if s.requestTimer != nil {
			s.stopRequestTimer()
		}
		s.Mu.Unlock()
		return &emptypb.Empty{}, nil
	}

	entry := NewPbftLogEntry(request.SequenceNumber, request.View, request.Request, request.Digest)
	entry.State = PrePrepared
	entry.PrePrepare = request
	s.setLogEntry(request.SequenceNumber, entry)

	log.Printf("[Node: %s] Received PrePrepare (v=%d, n=%d)\n", myNodeId, request.View, request.SequenceNumber)

	s.Mu.Lock()
	if s.State == Backup && s.requestTimer == nil {
		s.startRequestTimer()
	}
	// update sequence number during reproposal, so that client requests can start after that.
	s.SequenceNumber = max(s.SequenceNumber, request.SequenceNumber)
	s.Mu.Unlock()

	s.Mu.RLock()
	myPrivateKey := s.PrivateKey
	s.Mu.RUnlock()

	prepareMessage := &proto.PrepareRequest{
		View:           request.View,
		SequenceNumber: request.SequenceNumber,
		Digest:         request.Digest,
		ReplicaId:      myNodeId,
	}
	sig, err := utils.SignPrepare(prepareMessage, myPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign Prepare: %w", err)
	}
	prepareMessage.Signature = sig

	collectorAddr := peers[int(request.View)%len(peers)]

	go s.sendPrepareToCollector(collectorAddr, prepareMessage)
	log.Printf("[Node: %s] Sending prepare to %s", myNodeId, collectorAddr)

	//log.Println("PrePrepare releasing lock")
	return &emptypb.Empty{}, nil
}
