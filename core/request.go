package core

import (
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"pbft/utils"

	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) ClientRequest(ctx context.Context, request *proto.Request) (*emptypb.Empty, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if IsDead(s.State) {
		return nil, fmt.Errorf("node %s is dead", s.NodeId)
	}
	if s.State != Primary {
		return nil, fmt.Errorf("node %s is not primary", s.NodeId)
	}
	clientPubKey, ok := s.PublicKeys[request.ClientId]
	if !ok {
		return nil, fmt.Errorf("unknown client ID: %s", request.ClientId)
	}
	sigData := []byte(fmt.Sprintf("%v%d%s", request.Transaction, request.Timestamp, request.ClientId))
	if !utils.Verify(sigData, request.Signature, clientPubKey) {
		return nil, fmt.Errorf("invalid client signature")
	}
	s.SequenceNumber++
	n := s.SequenceNumber
	v := s.CurrentView
	requestDigest := utils.Digest(request)

	log.Printf("[Primary %s] Received ClientRequest. Assigning (v=%d, n=%d)\n", s.NodeId, v, n)
	entry := NewPbftLogEntry(n, v, request, requestDigest)
	entry.State = PrePrepared
	s.Log[n] = entry

	prePrepareMessage := &proto.PrePrepareRequest{
		View:           v,
		SequenceNumber: n,
		Digest:         requestDigest,
		Request:        request,
	}
	sig, err := utils.Sign(utils.Digest(request), s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign PrePrepare: %w", err)
	}
	prePrepareMessage.Signature = sig
	entry.PrePrepare = prePrepareMessage

	for _, peerAddr := range s.Peers {
		if peerAddr == s.NodeId {
			continue
		}
		go s.sendPrePrepare(peerAddr, prePrepareMessage)
	}
	return &emptypb.Empty{}, nil
}
