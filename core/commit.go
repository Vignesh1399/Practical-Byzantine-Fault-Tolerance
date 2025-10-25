package core

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"pbft/proto"
	"pbft/utils"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *PbftServer) broadcastCommitCert(peer string, cert *proto.CommitCertificate) {
	client, ok := s.Connections[peer]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := client.BroadcastCommitCert(ctx, cert)
	if err != nil {
		log.Printf("[Node: %s] Error broadcasting CommitCert to %s: %v", s.NodeId, peer, err)
	}
}

func (s *PbftServer) sendCommitToCollector(collectorAddr string, request *proto.CommitRequest) {
	client, ok := s.Connections[collectorAddr]
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := client.Commit(ctx, request)
	if err != nil {
		log.Printf("[Node: %s] Error sending Commit to %s: %v", s.NodeId, collectorAddr, err)
	}
}

func (s *PbftServer) Commit(ctx context.Context, request *proto.CommitRequest) (*emptypb.Empty, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if IsDead(s.State) || s.State != Primary || request.View != s.CurrentView {
		return nil, fmt.Errorf("invalid state/view")
	}

	replicaPubKey, ok := s.PublicKeys[request.ReplicaId]
	if !ok {
		return nil, fmt.Errorf("unknown replica")
	}

	if !utils.VerifyCommit(request, replicaPubKey) {
		return nil, fmt.Errorf("invalid Commit signature")
	}

	n := request.SequenceNumber
	v := request.View
	entry, ok := s.Log[n]
	if !ok {
		return nil, fmt.Errorf("no log entry for sequence %d", n)
	}
	if !bytes.Equal(entry.Digest, request.Digest) {
		return nil, fmt.Errorf("digest mismatch")
	}
	if entry.State >= Committed {
		return &emptypb.Empty{}, nil
	}

	collector := s.getOrCreateCollector(n, false)
	_, exists := collector.commitVotes[request.ReplicaId]
	if exists {
		return &emptypb.Empty{}, nil
	}
	log.Printf("[Primary %s] Received Commit from %s for (v=%d, n=%d). Total commits: %d\n", s.NodeId, request.ReplicaId, v, n, len(collector.commitVotes))
	collector.commitVotes[request.ReplicaId] = request

	requiredVotes := len(s.Peers) - s.f
	if entry.State >= Prepared && len(collector.commitVotes) >= requiredVotes {
		log.Printf("[Primary %s] Commit Quorum (v=%d, n=%d). Broadcasting Certificate", s.NodeId, v, n)
		entry.State = Committed
		cert := &proto.CommitCertificate{
			View:           v,
			SequenceNumber: n,
			Digest:         entry.Digest,
		}
		for _, vote := range collector.commitVotes {
			cert.CommitRequests = append(cert.CommitRequests, vote)
		}
		for _, peerAddr := range s.Peers {
			if peerAddr == s.NodeId {
				s.processCommitCert(cert)
				continue
			}
			go s.broadcastCommitCert(peerAddr, cert)
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *PbftServer) processCommitCert(cert *proto.CommitCertificate) error {
	if IsDead(s.State) || cert.View != s.CurrentView {
		return fmt.Errorf("invalid state/view")
	}

	n := cert.SequenceNumber
	v := cert.View
	entry, ok := s.Log[n]
	if !ok {
		log.Printf("[Replica %s] No log entry %d CommitCert", s.NodeId, n)
		return fmt.Errorf("no pre-prepare %d", n)
	}
	if entry.State >= Committed {
		return nil
	}
	if !bytes.Equal(entry.Digest, cert.Digest) {
		return fmt.Errorf("[Node %s] digest mismatch n=%d", s.NodeId, n)
	}
	requiredVotes := len(s.Peers) - s.f
	if len(cert.CommitRequests) < requiredVotes {
		return fmt.Errorf("[Node %s] insufficient commit certs for n=%d", s.NodeId, n)
	}

	voters := make(map[string]bool)
	for _, vote := range cert.CommitRequests {
		if voters[vote.ReplicaId] {
			continue
		}
		replicaPublicKey, ok := s.PublicKeys[vote.ReplicaId]
		if !ok {
			return fmt.Errorf("unknown replica in certificate")
		}
		if !utils.VerifyCommit(vote, replicaPublicKey) {
			return fmt.Errorf("invalid cert signature from %s", vote.ReplicaId)
		}
		voters[vote.ReplicaId] = true
	}
	if len(voters) < requiredVotes {
		return fmt.Errorf("insufficient unique cert votes")
	}

	log.Printf("[Replica %s] Commit Certificate OK (v=%d, n=%d)", s.NodeId, v, n)
	entry.State = Committed
	entry.CommitCert = cert
	s.Pending[n] = entry.Request

	var execErr error
	for {
		nextSeq := s.LastExecSeq + 1
		requestToExec, ok := s.Pending[nextSeq]
		if !ok {
			break
		}
		logEntry, ok := s.Log[nextSeq]
		if !ok || logEntry.State < Committed {
			break
		}
		s.Mu.Unlock()
		execErr = s.executeTransaction(context.Background(), nextSeq, requestToExec)
		s.Mu.Lock()

		if execErr != nil {
			log.Printf("[Node %s] Error executing transaction for n=%d: %v", s.NodeId, nextSeq, execErr)
			break
		}
		delete(s.Pending, nextSeq)
		s.LastExecSeq = nextSeq
		entry.State = Executed
		log.Printf("[Node %s] Executed request (v=%d, n=%d)", s.NodeId, v, nextSeq)
		go s.sendReplyToClient(entry.Request, execErr == nil)
	}
	return nil
}

func (s *PbftServer) BroadcastCommitCert(ctx context.Context, cert *proto.CommitCertificate) (*emptypb.Empty, error) {
	s.Mu.Lock()
	s.processCommitCert(cert)
	s.Mu.Unlock()
	return &emptypb.Empty{}, nil
}
