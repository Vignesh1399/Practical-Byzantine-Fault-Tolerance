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

	if !utils.VerifyRequest(request, clientPubKey) {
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
	sig, err := utils.SignPrePrepare(prePrepareMessage, s.PrivateKey)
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

func (s *PbftServer) sendReplyToClient(request *proto.Request, result bool) {
	clientConnection, ok := s.ClientConn[s.ClientAddress]
	if !ok {
		log.Printf("Client connection not found for address: %s", s.ClientAddress)
		return
	}
	s.Mu.Lock()
	v := s.CurrentView
	myPrivateKey := s.PrivateKey
	s.Mu.Unlock()

	reply := &proto.Reply{
		View:      v,
		Timestamp: request.Timestamp,
		ClientId:  request.ClientId,
		ReplicaId: s.NodeId,
		Result:    result,
	}

	sig, err := utils.SignReply(reply, myPrivateKey)
	if err != nil {
		log.Printf("Error signing reply for client %s: %v", request.ClientId, err)
		return
	}
	reply.Signature = sig

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = clientConnection.ClientReply(ctx, reply)
	if err != nil {
		log.Printf("Error sending reply to client %s: %v", request.ClientId, err)
	} else {
		log.Printf("[Node %s] Sent reply to client %s for request (v=%d, ts=%d)", s.NodeId, request.ClientId, s.CurrentView, request.Timestamp)
	}
}
