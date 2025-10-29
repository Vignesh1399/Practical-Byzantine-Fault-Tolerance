package core

import (
	"log"
	"time"
)

func (s *PbftServer) startRequestTimer() {
	if s.requestTimer != nil {
		s.requestTimer.Stop()
	}
	timeout := s.RequestTimeout

	log.Printf("[Node %s] Starting request timer (%.1fs)", s.NodeId, timeout.Seconds())
	s.requestTimer = time.AfterFunc(timeout, s.handleRequestTimeout)
}

func (s *PbftServer) stopRequestTimer() {
	if s.requestTimer != nil {
		s.requestTimer.Stop()
		s.requestTimer = nil
		log.Printf("[Node %s] Stopped request timer", s.NodeId)
	}
}

func (s *PbftServer) handleRequestTimeout() {
	s.Mu.Lock()
	log.Printf("[Node %s] Request timer expired!", s.NodeId)
	s.requestTimer = nil
	if s.State == Backup {
		s.Mu.Unlock()
		s.startViewChange()
	} else {
		s.Mu.Unlock()
	}
}

func (s *PbftServer) startNewViewTimer(v int64) {
	s.stopNewViewTimer()

	timeout := s.NewViewTimeout
	s.NewViewTimeout *= 2

	if s.NewViewTimeout > 10*time.Second {
		s.NewViewTimeout /= 2
	}

	log.Printf("[Node %s] Starting new-view timer for v=%d (%.1fs)", s.NodeId, v, timeout.Seconds())
	s.newViewTimer = time.AfterFunc(timeout, func() {
		s.handleNewViewTimeout(v)
	})
}

func (s *PbftServer) stopNewViewTimer() {
	if s.newViewTimer != nil {
		s.newViewTimer.Stop()
		s.newViewTimer = nil
		log.Printf("[Node %s] Stopped new-view timer", s.NodeId)
	}
}

func (s *PbftServer) handleNewViewTimeout(v int64) {
	s.Mu.Lock()
	log.Printf("[Node %s] New-View timer for v=%d expired!", s.NodeId, v)
	s.newViewTimer = nil

	if s.State == ViewChanging && s.CurrentView == v {
		s.Mu.Unlock()
		s.startViewChange()
	} else {
		s.Mu.Unlock()
	}
}
