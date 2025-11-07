package core

import (
	"fmt"
	"pbft/proto"
	"pbft/utils"
	"time"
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

func NewPbftLogEntry(n int64, v int64, req *proto.Request, digest []byte) *PbftLogEntry {
	return &PbftLogEntry{
		SequenceNumber: n, State: NoStatus, View: v, Digest: digest, Request: req,
	}
}

func (s *PbftServer) getOrCreateCollector(n int64, isPrepare bool) *VoteCollector {
	if isPrepare {
		collector, ok := s.PrepareCollectors[n]
		if !ok {
			collector = &VoteCollector{
				prepareVotes:             make(map[string]*proto.PrepareRequest),
				commitVotes:              make(map[string]*proto.CommitRequest),
				optimisticTimer:          nil,
				optimisticTimeoutExpired: false,
				tookOptimisticPath:       false,
			}
			s.PrepareCollectors[n] = collector
		}
		return collector
	} else {
		collector, ok := s.CommitCollectors[n]
		if !ok {
			collector = &VoteCollector{
				prepareVotes:             make(map[string]*proto.PrepareRequest),
				commitVotes:              make(map[string]*proto.CommitRequest),
				optimisticTimer:          nil,
				optimisticTimeoutExpired: false,
				tookOptimisticPath:       false,
			}
			s.CommitCollectors[n] = collector
		}
		return collector
	}
}

func (s *PbftServer) getOrCreateCommitCollector(n int64) *VoteCollector {
	s.CommitCollectorsMu.Lock()
	defer s.CommitCollectorsMu.Unlock()
	return s.getOrCreateCollector(n, false)
}

func (s *PbftServer) getOrCreatePrepareCollector(n int64) *VoteCollector {
	s.PrepareCollectorsMu.Lock()
	defer s.PrepareCollectorsMu.Unlock()
	return s.getOrCreateCollector(n, true)
}

func (s *PbftServer) getOrCreateViewChangeCollector(v int64) *ViewChangeCollector {
	s.ViewChangeCollectorsMu.Lock()
	defer s.ViewChangeCollectorsMu.Unlock()

	collector, ok := s.ViewChangeCollectors[v]
	if !ok {
		collector = &ViewChangeCollector{
			votes: make(map[string]*proto.ViewChangeRequest),
		}
		s.ViewChangeCollectors[v] = collector
	}
	return collector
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

// Helper functions for attack checks
func (s *PbftServer) shouldCrash() bool {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	return s.Crash
}

func (s *PbftServer) shouldSendToInDark(peer string) bool {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	return !s.InDark[peer]
}

func (s *PbftServer) shouldDelayTiming() bool {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	return s.Timing
}

func (s *PbftServer) getTimingDelay() time.Duration {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	return s.TimingDelay
}

func (s *PbftServer) shouldInvalidSignature() bool {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	return s.InvalidSignature
}

func (s *PbftServer) shouldEquivocate(peer string) bool {
	s.AttackMu.RLock()
	defer s.AttackMu.RUnlock()
	if !s.Equivocation {
		return false
	}
	for _, node := range s.EquivocationNodes {
		if node == peer {
			return true
		}
	}
	return false
}
