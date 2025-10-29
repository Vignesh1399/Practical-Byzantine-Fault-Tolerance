package core

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	pb "pbft/proto"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) PrintDB(ctx context.Context, request *pb.PrintDBRequest) (*pb.PrintDBResponse, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	var dbState string

	for char := 'A'; char <= 'J'; char++ {
		clientKey := string(char)
		balanceStr, err := s.RedisClient.Get(context.Background(), clientKey).Result()

		if err == redis.Nil {
			dbState += fmt.Sprintf("Client '%s': Balance = 10 (default)\n", clientKey)
			continue
		}
		if err != nil {
			log.Printf("Error getting balance for client '%s': %v", clientKey, err)
			continue
		}
		dbState += fmt.Sprintf("Client '%s': Balance = %s\n", clientKey, balanceStr)
	}
	return &pb.PrintDBResponse{DbState: dbState}, nil
}

func (s *PbftServer) PrintLog(ctx context.Context, request *pb.PrintLogRequest) (*pb.PrintLogResponse, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	var logState string
	for i, entry := range s.DebugLog {
		logState += fmt.Sprintf("Log Entry %d: %s\n", i+1, entry)
	}
	return &pb.PrintLogResponse{Log: logState}, nil
}

func (s *PbftServer) PrintStatus(ctx context.Context, request *pb.PrintStatusRequest) (*pb.PrintStatusResponse, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	seq := request.GetSequenceNumber()
	logEntry, exists := s.getLogEntry(seq)
	var status string
	if !exists {
		status = NoStatus.String()
	} else {
		status = logEntry.State.String()
	}
	return &pb.PrintStatusResponse{Status: status}, nil
}

func (s *PbftServer) PrintView(ctx context.Context, request *pb.PrintLogRequest) (*pb.PrintLogResponse, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	var logState string
	for i, entry := range s.DebugNewView {
		logState += fmt.Sprintf("NewView Log Entry %d: %s\n", i+1, entry)
	}
	return &pb.PrintLogResponse{Log: logState}, nil
}

func (s *PbftServer) ResetState(ctx context.Context, request *emptypb.Empty) (*emptypb.Empty, error) {
	log.Printf("[Node %s] Received RESET command. Resetting all state.", s.NodeId)

	s.Mu.Lock()
	s.LogMu.Lock()
	s.PrepareCollectorsMu.Lock()
	s.CommitCollectorsMu.Lock()
	s.ExecMu.Lock()
	s.ViewChangeCollectorsMu.Lock()

	s.CurrentView = 0
	s.SequenceNumber = 0
	s.LastExecSeq = 0

	s.Log = make(map[int64]*PbftLogEntry)
	s.PrepareCollectors = make(map[int64]*VoteCollector)
	s.CommitCollectors = make(map[int64]*VoteCollector)
	s.Pending = make(map[int64]*pb.Request)
	s.ClientLastReply = make(map[string]int64)

	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	s.ViewChangeCollectors = make(map[int64]*ViewChangeCollector)
	if s.requestTimer != nil {
		s.requestTimer.Stop()
		s.requestTimer = nil
	}
	if s.newViewTimer != nil {
		s.newViewTimer.Stop()
		s.newViewTimer = nil
	}

	s.RequestTimeout = 2*time.Second + time.Duration(r.Intn(500))*time.Millisecond
	s.NewViewTimeout = 4*time.Second + time.Duration(r.Intn(500))*time.Millisecond

	s.DebugLog = []string{}
	s.DebugNewView = []string{}

	// 3. Reset the node's initial state (Primary or Backup for View 0)
	if s.NodeId == s.Peers[0] {
		s.State = Primary
	} else {
		s.State = Backup
	}

	s.ViewChangeCollectorsMu.Unlock()
	s.ExecMu.Unlock()
	s.CommitCollectorsMu.Unlock()
	s.PrepareCollectorsMu.Unlock()
	s.LogMu.Unlock()
	s.Mu.Unlock()

	err := s.RedisClient.FlushDB(context.Background()).Err()
	if err != nil {
		log.Printf("[Node %s] FAILED to flush Redis DB: %v", s.NodeId, err)
		return nil, fmt.Errorf("failed to flush redis: %w", err)
	}

	log.Printf("[Node %s] State and DB reset complete. Now %s.", s.NodeId, s.State)
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) KillRessurrect(ctx context.Context, request *pb.KillRessurrectRequest) (*emptypb.Empty, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if request.GetAlive() && s.State == Dead {
		log.Printf("[Node: %s] Ressurecting node\n", s.NodeId)
		s.State = Backup
	} else if request.GetAlive() && s.State != Dead {
		log.Printf("[Node: %s] Node is already alive\n", s.NodeId)
	} else {
		log.Printf("[Node: %s] Killing node\n", s.NodeId)
		s.State = Dead
		s.stopRequestTimer()
		s.stopNewViewTimer()
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) KillLeader(ctx context.Context, request *pb.KillLeaderRequest) (*pb.KillLeaderResponse, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if s.State == Primary {
		log.Printf("[Node: %s] Killing leader node\n", s.NodeId)
		s.State = Dead
		s.stopNewViewTimer()
		s.stopRequestTimer()
		return &pb.KillLeaderResponse{}, nil
	}
	log.Printf("[Node: %s] Node is not the leader, cannot kill\n", s.NodeId)
	return &pb.KillLeaderResponse{}, fmt.Errorf("node is not the leader, cannot kill")
}
