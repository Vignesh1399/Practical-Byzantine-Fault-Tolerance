package core

import (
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
		return nil, fmt.Errorf("Unknown primary")
	}
	ppSignatureData := []byte(fmt.Sprintf("%d%d%x", request.View, request.SequenceNumber, request.Digest))
	if !utils.Verify(ppSignatureData, request.Signature, primaryPubKey) {
		return nil, fmt.Errorf("invalid PrePrepare signature from primary")
	}

	if s.Log[request.SequenceNumber] != nil {
		log.Printf("[Node: %s] Already received PrePrepare for (v=%d, n=%d)", s.NodeId, request.View, request.SequenceNumber)
		return &emptypb.Empty{}, nil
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
	sig, err := utils.Sign(utils.Digest(request.Request), s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign Prepare: %w", err)
	}
	prepareMessage.Signature = sig

	for _, peerAddr := range s.Peers {
		if peerAddr == s.NodeId {
			continue
		}
		//go s.sendPrepare(peerAddr, prepareMessage)

	}
	return &emptypb.Empty{}, nil
}
