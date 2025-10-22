package main

import pb "pbft/proto"

type PbftClientServer struct {
	pb.UnimplementedPbftServer
}
