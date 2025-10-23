package core

import (
	"fmt"
	"pbft/proto"
	"pbft/utils"
)

func (s *PbftServer) GetClientConnection(addr string) (proto.ClientListenerClient, error) {
	s.clientConnMu.Lock()
	defer s.clientConnMu.Unlock()
	if client, ok := s.clientConn[addr]; ok {
		return client, nil
	}
	conn, err := utils.Connect(addr)
	if err != nil {
		return nil, fmt.Errorf("failed connect back client %s: %w", addr, err)
	}
	client := proto.NewClientListenerClient(conn)
	s.clientConn[addr] = client
	return client, nil
}

func (s *PbftServer) getOrCreateCollector(n int64, isPrepare bool) *VoteCollector {
	var collectors map[int64]*VoteCollector
	if isPrepare {
		collectors = s.prepareCollectors
	} else {
		collectors = s.commitCollectors
	}

	collector, ok := collectors[n]
	if !ok {
		collector = &VoteCollector{
			prepareVotes: make(map[string]*proto.PrepareRequest),
			commitVotes:  make(map[string]*proto.CommitRequest),
		}
		collectors[n] = collector
	}
	return collector
}

func NewPbftLogEntry(n int64, v int64, req *proto.Request, digest []byte) *PbftLogEntry {
	return &PbftLogEntry{
		SequenceNumber: n, State: None, View: v, Digest: digest, Request: req,
	}
}
