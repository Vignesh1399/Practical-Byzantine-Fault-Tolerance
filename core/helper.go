package core

import (
	"fmt"
	"pbft/proto"
	"pbft/utils"
)

func (s *PbftServer) GetClientConnection(addr string) (proto.ClientListenerClient, error) {
	s.ClientConnMu.Lock()
	defer s.ClientConnMu.Unlock()
	if client, ok := s.ClientConn[addr]; ok {
		return client, nil
	}
	conn, err := utils.Connect(addr)
	if err != nil {
		return nil, fmt.Errorf("failed connect back client %s: %w", addr, err)
	}
	client := proto.NewClientListenerClient(conn)
	s.ClientConn[addr] = client
	return client, nil
}

func (s *PbftServer) getOrCreateCollector(n int64, isPrepare bool) *VoteCollector {
	var collectors map[int64]*VoteCollector
	if isPrepare {
		collectors = s.PrepareCollectors
	} else {
		collectors = s.CommitCollectors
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

func (s *PbftServer) getLogEntry(n int64) (*PbftLogEntry, bool) {
	s.LogMu.RLock()
	defer s.LogMu.RUnlock()
	entry, ok := s.Log[n]
	return entry, ok
}

func (s *PbftServer) setLogEntry(n int64, entry *PbftLogEntry) {
	s.LogMu.Lock()
	defer s.LogMu.Unlock()
	s.Log[n] = entry
}
