package core

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	pb "pbft/proto"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) PrintDB(ctx context.Context, request *pb.PrintDBRequest) (*pb.PrintDBResponse, error) {
	s.ExecMu.Lock()
	defer s.ExecMu.Unlock()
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
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	filename := fmt.Sprintf("PrintLog_%s.txt", s.NodeId)

	totalEntries := len(s.DebugLog)
	var logState string

	// Determine split point
	splitPoint := totalEntries - 5

	// Write older entries to file
	logsDir := "logs"
	os.MkdirAll(logsDir, 0755)
	filePath := filepath.Join(logsDir, filename)

	file, err := os.Create(filePath)
	if err != nil {
		log.Printf("[Node %s] Error creating %s: %v", s.NodeId, filePath, err)
	} else {
		defer file.Close()
		for i := 0; i < totalEntries; i++ {
			file.WriteString(fmt.Sprintf("Log Entry %d: %s\n", i+1, s.DebugLog[i]))
		}
		log.Printf("[Node %s] Wrote %d log entries to %s", s.NodeId, totalEntries, filePath)
	}

	// Return only last 5 entries
	for i := max(0, splitPoint); i < totalEntries; i++ {
		logState += fmt.Sprintf("Log Entry %d: %s\n", i+1, s.DebugLog[i])
	}

	return &pb.PrintLogResponse{Log: logState}, nil
}

func (s *PbftServer) PrintStatus(ctx context.Context, request *pb.PrintStatusRequest) (*pb.PrintStatusResponse, error) {
	s.LogMu.RLock()
	defer s.LogMu.RUnlock()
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
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	// include nodeId in the filename
	filename := fmt.Sprintf("PrintView_%s.txt", s.NodeId)
	totalEntries := len(s.DebugNewView)
	var logState string

	// Determine split point
	splitPoint := totalEntries - 5

	// Write older entries to file
	logsDir := "logs"
	os.MkdirAll(logsDir, 0755)
	filePath := filepath.Join(logsDir, filename)

	file, err := os.Create(filePath)
	if err != nil {
		log.Printf("[Node %s] Error creating %s: %v", s.NodeId, filePath, err)
	} else {
		defer file.Close()
		for i := 0; i < totalEntries; i++ {
			file.WriteString(fmt.Sprintf("NewView Log Entry %d: %s\n", i+1, s.DebugNewView[i]))
		}
		log.Printf("[Node %s] Wrote %d NewView log entries to %s", s.NodeId, totalEntries, filePath)
	}

	// Return only last 5 entries
	for i := max(0, splitPoint); i < totalEntries; i++ {
		logState += fmt.Sprintf("NewView Log Entry %d: %s\n", i+1, s.DebugNewView[i])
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
	s.AttackMu.Lock()

	s.CurrentView = 0
	s.SequenceNumber = 0
	s.LastExecSeq = 0

	s.Log = make(map[int64]*PbftLogEntry)
	s.PrepareCollectors = make(map[int64]*VoteCollector)
	s.CommitCollectors = make(map[int64]*VoteCollector)
	s.ClientLastReply = make(map[string]int64)

	s.ViewChangeCollectors = make(map[int64]*ViewChangeCollector)
	if s.requestTimer != nil {
		s.requestTimer.Stop()
		s.requestTimer = nil
	}
	if s.newViewTimer != nil {
		s.newViewTimer.Stop()
		s.newViewTimer = nil
	}

	s.RequestTimeout = time.Second + 500*time.Millisecond
	s.NewViewTimeout = time.Second + 500*time.Millisecond

	s.DebugLog = []string{}
	s.DebugNewView = []string{}

	// Reset attack configuration
	s.InvalidSignature = false
	s.Crash = false
	s.InDark = make(map[string]bool)
	s.Timing = false
	s.TimingDelay = 0
	s.Equivocation = false
	s.EquivocationNodes = make([]string, 0)
	s.OptimisticTimeout = 10 * time.Millisecond

	s.AttackMu.Unlock()

	// 3. Reset the node's initial state (Primary or Backup for View 0)
	// This also resurrects the node if it was dead due to crash attack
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

func (s *PbftServer) ConfigureAttack(ctx context.Context, request *pb.ConfigureAttackRequest) (*emptypb.Empty, error) {
	s.AttackMu.Lock()
	defer s.AttackMu.Unlock()
	s.InvalidSignature = request.GetInvalidSignature()
	s.Timing = request.GetTiming()
	s.TimingDelay = time.Duration(request.GetTimingDelayMs()) * time.Millisecond
	s.Equivocation = request.GetEquivocation()

	// Reset InDark map
	s.InDark = make(map[string]bool)
	for _, target := range request.GetInDarkTargets() {
		s.InDark[target] = true
		log.Printf("[Node %s] In-dark attack: will avoid sending messages to %s", s.NodeId, target)
	}

	// Reset EquivocationNodes
	s.EquivocationNodes = make([]string, 0)
	for _, node := range request.GetEquivocationNodes() {
		s.EquivocationNodes = append(s.EquivocationNodes, node)
		log.Printf("[Node %s] Equivocation attack: will send seq n+1 to %s", s.NodeId, node)
	}
	s.Crash = request.GetCrash() // Store the crash setting

	log.Printf("[Node %s] Attack configuration updated: InvalidSignature=%v, Crash=%v, Timing=%v (delay=%v), Equivocation=%v, InDark=%v", s.NodeId, s.InvalidSignature, request.GetCrash(), s.Timing, s.TimingDelay, s.Equivocation, len(s.InDark) > 0)

	return &emptypb.Empty{}, nil
}
