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
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := client.PrePrepare(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending PrePrepare to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) PrePrepare(ctx context.Context, request *proto.PrePrepareRequest) (*emptypb.Empty, error) {
	s.Mu.Lock()
	defer s.Mu.Lock()

	if IsDead(s.State) {
		log.Printf("[Node: %s] Dead", s.NodeId)
		return nil, fmt.Errorf("[Node: %s] Dead", s.NodeId)
	}
	if request.View != s.CurrentView {
		log.Printf("[Node: %s] Wrong View, current view: %d, request view: %d", s.NodeId, s.CurrentView, request.View)
		return nil, fmt.Errorf("[Node: %s] Wrong View", s.NodeId)
	}

	primaryNode := s.Peers[int(s.CurrentView)%len(s.Peers)]
	primaryPubKey, ok := s.PublicKeys[primaryNode]
	if !ok {
		return nil, fmt.Errorf("unknown primary")
	}

	if !utils.VerifyPrePrepare(request, primaryPubKey) {
		return nil, fmt.Errorf("invalid primary signature")
	}

	if s.Log[request.SequenceNumber] != nil {
		log.Printf("[Node: %s] Already received PrePrepare for (v=%d, n=%d)", s.NodeId, request.View, request.SequenceNumber)
		return &emptypb.Empty{}, nil
	}

	requestDigest := utils.Digest(request.Request)
	if !bytes.Equal(requestDigest, request.Digest) {
		return nil, fmt.Errorf("digests mismatch")
	}

	entry := NewPbftLogEntry(request.SequenceNumber, request.View, request.Request, request.Digest)
	entry.State = PrePrepared
	entry.PrePrepare = request
	s.Log[request.SequenceNumber] = entry

	log.Printf("[Node: %s] Received PrePrepare (v=%d, n=%d)\n", s.NodeId, request.View, request.SequenceNumber)

	prepareMessage := &proto.PrepareRequest{
		View:           request.View,
		SequenceNumber: request.SequenceNumber,
		Digest:         request.Digest,
		ReplicaId:      s.NodeId,
	}
	sig, err := utils.SignPrepare(prepareMessage, s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign Prepare: %w", err)
	}
	prepareMessage.Signature = sig

	collectorAddr := s.Peers[int(request.View)%len(s.Peers)]

	go s.sendPrepareToCollector(collectorAddr, prepareMessage)
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) sendPrepareToCollector(collectorAddr string, request *proto.PrepareRequest) {
	client, ok := s.Connections[collectorAddr]
	if !ok {
		log.Printf("[Node: %s] Invalid collector address: %s", s.NodeId, collectorAddr)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := client.Prepare(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending Prepare to %s: %v", s.NodeId, collectorAddr, err)
	}
}
