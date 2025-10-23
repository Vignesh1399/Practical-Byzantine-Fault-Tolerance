package main

import (
	"context"
	"log"
	"net"
	pb "pbft/proto"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *ClientServer) SendReply(ctx context.Context, in *pb.Reply) (*emptypb.Empty, error) {
	log.Printf("Client %s received reply for transaction at timestamp %d, result: %v", in.ClientId, in.Timestamp, in.Result)
	return &emptypb.Empty{}, nil
}

func startServer() {
	lis, err := net.Listen("tcp", ":50058")
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	s := grpc.NewServer()
	pb.RegisterClientListenerServer(s, &ClientServer{})
	log.Printf("client server listening at %v", lis.Addr())
	if err := s.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}
