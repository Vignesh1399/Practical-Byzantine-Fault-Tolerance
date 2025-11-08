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
		return s.executeNullRequest(ctx, seq, myNodeId)
	}

	// Handle read-only requests (Balance query)
	if request.GetTransaction().GetToClientId() == "READ_ONLY" {
		return s.executeBalanceQuery(ctx, seq, request, myNodeId)
	}

	// Handle write transactions
	fromClient := request.GetTransaction().GetFromClientId()
	toClient := request.GetTransaction().GetToClientId()
	amount := request.GetTransaction().GetAmount()

	// Check for duplicate transaction
	idempotencyKey := fmt.Sprintf("tx_id:%s_%d", request.GetClientId(), request.GetTimestamp())
	_, err := s.RedisClient.Get(ctx, idempotencyKey).Result()
	if err == nil {
		log.Printf("[Node: %s] Detected duplicate transaction for seq %d (key: %s)", s.NodeId, seq, idempotencyKey)
		return true, "Duplicate transaction", nil
	}
	if err != redis.Nil {
		return false, "Internal idempotency check error", fmt.Errorf("failed check idempotency key %d: %v", seq, err)
	}

	// Route to appropriate transaction handler
	if fromClient == "SYSTEM" {
		// DEPOSIT: SYSTEM -> account
		return s.executeDeposit(ctx, seq, toClient, amount, idempotencyKey, myNodeId)
	} else if toClient == "SYSTEM" {
		// WITHDRAW: account -> SYSTEM
		return s.executeWithdraw(ctx, seq, request, fromClient, amount, idempotencyKey, myNodeId)
	} else if amount == -1 {
		// AMALGAMATE: Transfer all funds from one account to another
		return s.executeAmalgamate(ctx, seq, fromClient, toClient, idempotencyKey, myNodeId)
	} else {
		// TRANSFER: account -> account
		return s.executeTransfer(ctx, seq, request, fromClient, toClient, amount, idempotencyKey, myNodeId)
	}
}

// executeNullRequest handles null requests (filling gaps in sequence numbers)
func (s *PbftServer) executeNullRequest(ctx context.Context, seq int64, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing null request for seq %d (filling gap)", myNodeId, seq)
	pipe := s.RedisClient.TxPipeline()
	_, err := pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for null request: %v", err)
	}
	return true, "Null request executed", nil
}

// executeBalanceQuery handles read-only balance queries (bal transaction type)
func (s *PbftServer) executeBalanceQuery(ctx context.Context, seq int64, request *proto.Request, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing read-request (balance query) for seq %d, client %s", myNodeId, seq, request.Transaction.FromClientId)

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
		balanceStr = "10" // Default balance
	}

	pipe := s.RedisClient.TxPipeline()
	pipe.Set(ctx, idempotencyKey, "done", 0)
	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction: %v", err)
	}

	return true, balanceStr, nil
}

// executeDeposit handles deposit transactions (dc transaction type: SYSTEM -> account)
func (s *PbftServer) executeDeposit(ctx context.Context, seq int64, account string, amount int64, idempotencyKey string, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing DEPOSIT for seq %d: SYSTEM -> %s, amount: %d", myNodeId, seq, account, amount)

	// Initialize account if it doesn't exist
	pipe := s.RedisClient.TxPipeline()
	pipe.SetNX(ctx, account, 10, 0) // Default balance: 10

	// Deposit: add amount to account
	pipe.IncrBy(ctx, account, amount)
	pipe.Set(ctx, idempotencyKey, "done", 0)

	_, err := pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for deposit: %v", err)
	}

	message := fmt.Sprintf("Deposit successful: %d added to %s", amount, account)
	return true, message, nil
}

// executeWithdraw handles withdrawal transactions (wc transaction type: account -> SYSTEM)
func (s *PbftServer) executeWithdraw(ctx context.Context, seq int64, request *proto.Request, account string, amount int64, idempotencyKey string, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing WITHDRAW for seq %d: %s -> SYSTEM, amount: %d", myNodeId, seq, account, amount)

	// Get current balance
	balanceStr, err := s.RedisClient.Get(ctx, account).Result()
	if err != nil && err != redis.Nil {
		return false, "Internal DB error", fmt.Errorf("failed get balance %s: %v", account, err)
	}

	var currentBalance int64
	if err == redis.Nil {
		currentBalance = 10 // Default balance
	} else {
		currentBalance, _ = strconv.ParseInt(balanceStr, 10, 64)
	}

	pipe := s.RedisClient.TxPipeline()
	pipe.SetNX(ctx, account, 10, 0) // Initialize if doesn't exist

	result := true
	message := "Withdrawal successful"

	// Check for sufficient funds
	if currentBalance < amount {
		log.Printf("[Node %s] Withdrawal FAILED Insufficient funds %s (has %d, needs %d)", s.NodeId, account, currentBalance, amount)
		amount = 0
		result = true
		message = fmt.Sprintf("Insufficient funds: %s has %d, needs %d", account, currentBalance, request.GetTransaction().GetAmount())
	} else {
		// Withdraw: subtract amount from account
		pipe.IncrBy(ctx, account, -amount)
		message = fmt.Sprintf("Withdrawal successful: %d withdrawn from %s", amount, account)
	}

	pipe.Set(ctx, idempotencyKey, "done", 0)

	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for withdraw: %v", err)
	}

	return result, message, nil
}

// executeTransfer handles transfer transactions (ts transaction type: account -> account)
func (s *PbftServer) executeTransfer(ctx context.Context, seq int64, request *proto.Request, fromAccount string, toAccount string, amount int64, idempotencyKey string, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing TRANSFER for seq %d: %s -> %s, amount: %d", myNodeId, seq, fromAccount, toAccount, amount)

	// Get current balance of source account
	balanceStr, err := s.RedisClient.Get(ctx, fromAccount).Result()
	if err != nil && err != redis.Nil {
		return false, "Internal DB error", fmt.Errorf("failed get balance %s: %v", fromAccount, err)
	}

	var currentBalance int64
	if err == redis.Nil {
		currentBalance = 10 // Default balance
	} else {
		currentBalance, _ = strconv.ParseInt(balanceStr, 10, 64)
	}

	pipe := s.RedisClient.TxPipeline()
	pipe.SetNX(ctx, fromAccount, 10, 0) // Initialize if doesn't exist
	pipe.SetNX(ctx, toAccount, 10, 0)   // Initialize if doesn't exist

	result := true
	message := "Transfer successful"

	// Check for sufficient funds
	if currentBalance < amount {
		log.Printf("[Node %s] Transfer FAILED Insufficient funds %s (has %d, needs %d)", s.NodeId, fromAccount, currentBalance, amount)
		amount = 0
		result = true
		message = fmt.Sprintf("Insufficient funds: %s has %d, needs %d", fromAccount, currentBalance, request.GetTransaction().GetAmount())
	} else {
		// Transfer: subtract from source, add to destination
		pipe.IncrBy(ctx, fromAccount, -amount)
		pipe.IncrBy(ctx, toAccount, amount)
		message = fmt.Sprintf("Transfer successful: %d from %s to %s", amount, fromAccount, toAccount)
	}

	pipe.Set(ctx, idempotencyKey, "done", 0)

	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for transfer: %v", err)
	}

	return result, message, nil
}

// executeAmalgamate handles amalgamate transactions (amg transaction type: transfer all funds)
func (s *PbftServer) executeAmalgamate(ctx context.Context, seq int64, fromAccount string, toAccount string, idempotencyKey string, myNodeId string) (bool, string, error) {
	log.Printf("[Node: %s] Executing AMALGAMATE for seq %d: %s -> %s (transfer all funds)", myNodeId, seq, fromAccount, toAccount)

	// Get current balance of source account
	balanceStr, err := s.RedisClient.Get(ctx, fromAccount).Result()
	if err != nil && err != redis.Nil {
		return false, "Internal DB error", fmt.Errorf("failed get balance %s: %v", fromAccount, err)
	}

	var currentBalance int64
	if err == redis.Nil {
		currentBalance = 10 // Default balance
	} else {
		currentBalance, _ = strconv.ParseInt(balanceStr, 10, 64)
	}

	pipe := s.RedisClient.TxPipeline()
	pipe.SetNX(ctx, fromAccount, 10, 0) // Initialize if doesn't exist
	pipe.SetNX(ctx, toAccount, 10, 0)   // Initialize if doesn't exist

	result := true
	message := "AMALGAMATE successful"

	if currentBalance <= 0 {
		message = fmt.Sprintf("AMALGAMATE skipped: %s has no funds", fromAccount)
	} else {
		// Amalgamate: transfer all funds from source to destination
		pipe.IncrBy(ctx, fromAccount, -currentBalance)
		pipe.IncrBy(ctx, toAccount, currentBalance)
		message = fmt.Sprintf("AMALGAMATE successful: %d transferred from %s to %s", currentBalance, fromAccount, toAccount)
	}

	pipe.Set(ctx, idempotencyKey, "done", 0)

	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, "Internal DB transaction error", fmt.Errorf("failed redis transaction for amalgamate: %v", err)
	}

	return result, message, nil
}
