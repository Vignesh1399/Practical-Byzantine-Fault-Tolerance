package core

import (
	"context"
	"log"
	"pbft/proto"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) sendPrePrepare(peer string, msg *proto.PrePrepareRequest) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := client.PrePrepare(ctx, msg)
	if err != nil {
		log.Printf("[Node: %s] Error sending PrePrepare to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) PrePrepare(ctx context.Context, in *proto.PrePrepareRequest) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}
