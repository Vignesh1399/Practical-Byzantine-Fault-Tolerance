package core

import (
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"strconv"

	"github.com/redis/go-redis/v9"
)

func (s *PbftServer) executeTransaction(ctx context.Context, seq int64, request *proto.Request) (bool, string, error) {
	s.Mu.RLock()
	myNodeId := s.NodeId
	s.Mu.RUnlock()

	// Handle null requests
	// They must be executed (committed) so that execution can progress past these gaps
	if request.ClientId == "null" {
		log.Printf("[Node: %s] Executing null request for seq %d (filling gap)", myNodeId, seq)
		pipe := s.RedisClient.TxPipeline()
		pipe.Set(ctx, "last_seq", seq, 0)
		_, err := pipe.Exec(ctx)
		if err != nil {
			return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for null request: %v", err)
		}
		return true, "Null request executed", nil
	}

	if request.GetTransaction().GetToClientId() == "READ_ONLY" {
		log.Printf("[Node: %s] Executing read-request (fallback) for seq %d, client %s", myNodeId, seq, request.Transaction.FromClientId)

		idempotencyKey := fmt.Sprintf("tx_id:%s_%d", request.GetClientId(), request.GetTimestamp())
		_, err := s.RedisClient.Get(ctx, idempotencyKey).Result()
		if err == nil {
			log.Printf("[Node: %s] Detected duplicate read transaction for seq %d", myNodeId, seq)
			return true, "Duplicate read transaction", nil
		}

		fromClient := request.Transaction.FromClientId
		balanceStr, err := s.RedisClient.Get(ctx, fromClient).Result()
		if err != nil && err != redis.Nil {
			return false, "Internal DB error", fmt.Errorf("failed get balance %s: %v", fromClient, err)
		}
		if err == redis.Nil {
			balanceStr = "10" // Default
		}

		pipe := s.RedisClient.TxPipeline()
		pipe.Set(ctx, idempotencyKey, "done", 0)
		pipe.Set(ctx, "last_seq", seq, 0)
		_, err = pipe.Exec(ctx)
		if err != nil {
			return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction: %v", err)
		}

		return true, balanceStr, nil
	}

	log.Printf("[Node: %s] Executing request for seq %d, client %s", myNodeId, seq, request.Transaction.FromClientId)
	idempotencyKey := fmt.Sprintf("tx_id:%s_%d", request.GetClientId(), request.GetTimestamp())
	_, err := s.RedisClient.Get(ctx, idempotencyKey).Result()
	if err == nil {
		log.Printf("[Node: %s] Detected duplicate transaction for seq %d (key: %s)", s.NodeId, seq, idempotencyKey)
		return true, "Duplicate transaction", nil
	}
	if err != redis.Nil {
		return false, "Internal idempotency check error", fmt.Errorf("failed check idempotency key %d: %v", seq, err)
	}
	fromClient := request.GetTransaction().GetFromClientId()
	balanceStr, err := s.RedisClient.Get(ctx, fromClient).Result()
	if err != nil && err != redis.Nil {
		return false, "Internal DB error", fmt.Errorf("failed get balance %s: %v", fromClient, err)
	}

	var currentBalance int64
	if err == redis.Nil {
		currentBalance = 10
	} else {
		currentBalance, _ = strconv.ParseInt(balanceStr, 10, 64)
	}
	amount := request.GetTransaction().GetAmount()
	result := true
	message := "Transaction successful"

	if currentBalance < amount {
		log.Printf("[Node %s] Transaction FAILED Insufficient funds %s (has %d, needs %d)", s.NodeId, fromClient, currentBalance, amount)
		amount = 0
		result = false
		message = fmt.Sprintf("Insufficient funds: %s has %d, needs %d", fromClient, currentBalance, request.GetTransaction().GetAmount())
	}

	pipe := s.RedisClient.TxPipeline()
	pipe.SetNX(ctx, request.GetTransaction().GetFromClientId(), 10, 0)
	pipe.SetNX(ctx, request.GetTransaction().GetToClientId(), 10, 0)
	pipe.IncrBy(ctx, request.GetTransaction().GetFromClientId(), -int64(amount))
	pipe.IncrBy(ctx, request.GetTransaction().GetToClientId(), int64(amount))
	pipe.Set(ctx, "last_seq", seq, 0)
	pipe.Set(ctx, idempotencyKey, "done", 0)

	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction: %v", err)
	}

	return result, message, nil

}
