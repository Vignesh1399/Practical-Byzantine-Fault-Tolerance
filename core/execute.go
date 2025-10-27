package core

import (
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"strconv"

	"github.com/redis/go-redis/v9"
)

func (s *PbftServer) executeTransaction(ctx context.Context, seq int64, request *proto.Request) error {
	idempotencyKey := fmt.Sprintf("tx_id:%s_%d", request.GetClientId(), request.GetTimestamp())
	_, err := s.RedisClient.Get(ctx, idempotencyKey).Result()
	if err == nil {
		log.Printf("[Node: %s] Detected duplicate transaction for seq %d (key: %s)", s.NodeId, seq, idempotencyKey)
		return nil
	}
	if err != redis.Nil {
		return fmt.Errorf("failed check idempotency key %d: %v", seq, err)
	}
	fromClient := request.GetTransaction().GetFromClientId()
	balanceStr, err := s.RedisClient.Get(ctx, fromClient).Result()
	if err != nil && err != redis.Nil {
		return fmt.Errorf("failed get balance %s: %v", fromClient, err)
	}

	var currentBalance int64
	if err == redis.Nil {
		currentBalance = 10
	} else {
		currentBalance, _ = strconv.ParseInt(balanceStr, 10, 64)
	}
	amount := request.GetTransaction().GetAmount()
	insufficientBalanceError := false
	if currentBalance < amount {
		log.Printf("[Node %s] Transaction FAILED Insufficient funds %s (has %d, needs %d)", s.NodeId, fromClient, currentBalance, amount)
		amount = 0
		insufficientBalanceError = true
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
		return fmt.Errorf("failed redis transaction: %v", err)
	}

	if insufficientBalanceError {
		log.Printf("[Node %s] Executed transaction for seq %d: %s -> %s, amount %d (INSUFFICIENT FUNDS)", s.NodeId, seq, fromClient, request.GetTransaction().GetToClientId(), amount)
	}

	return nil

}
