package main

import pb "pbft/proto"

type ClientServer struct {
	pb.UnimplementedClientListenerServer
}
