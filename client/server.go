package main

import (
	"context"
	"log"
	"net"
	pb "pbft/proto"
	"pbft/utils"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (c *ClientServer) ClientReply(ctx context.Context, reply *pb.Reply) (*emptypb.Empty, error) {
	// log.Printf("Client %s received reply for transaction at timestamp %d, result: %v, replica: %s", reply.ClientId, reply.Timestamp, reply.Result, reply.ReplicaId)

	c.Mu.RLock()
	client, clientExists := c.Clients[reply.ClientId]
	c.Mu.RUnlock()

	if !clientExists {
		// log.Printf("[Client Listener] Received reply for unknown client %s. Dropping.", reply.ClientId)
		return &emptypb.Empty{}, nil
	}

	replicaPublicKey, ok := c.nodeKeys[reply.ReplicaId]
	if !ok {
		// log.Printf("[Client %s] Received reply from unknown replica %s. Dropping.", client.Id, reply.ReplicaId)
		return &emptypb.Empty{}, nil
	}

	if !utils.VerifyReply(reply, replicaPublicKey) {
		// log.Printf("[Client %s] Received invalid signature from replica %s. Dropping.", client.Id, reply.ReplicaId)
		return &emptypb.Empty{}, nil
	}

	// Extract and cache view from reply
	if reply.View >= 0 {
		client.Mu.Lock()
		if client.CurrentView < reply.View {
			client.CurrentView = reply.View
		}
		client.Mu.Unlock()
	}

	c.Mu.RLock()
	replyChan, ok := client.PendingRequests[reply.Timestamp]
	c.Mu.RUnlock()

	if ok {
		select {
		case replyChan <- reply:
		default:
			// log.Printf("[Client %s] Reply channel for ts %d is not ready. Dropping.", client.Id, reply.Timestamp)
		}
	} else {
		// log.Printf("[Client %s] Received unexpected reply for ts %d. Dropping.", client.Id, reply.Timestamp)
	}

	return &emptypb.Empty{}, nil
}

func startServer(clientListerner *ClientServer) {
	lis, err := net.Listen("tcp", clientListerner.ListenAddr)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	s := grpc.NewServer()
	pb.RegisterClientListenerServer(s, clientListerner)
	log.Printf("client server listening at %v", lis.Addr())
	if err := s.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}
