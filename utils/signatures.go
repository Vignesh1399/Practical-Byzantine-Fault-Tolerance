package utils

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"log"
	"pbft/proto"
)

func HashData(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

func Sign(data []byte, privateKey *rsa.PrivateKey) ([]byte, error) {
	hashed := HashData(data)
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
	return rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hashed, opts)
}

func Verify(data []byte, signature []byte, publicKey *rsa.PublicKey) bool {
	if publicKey == nil {
		log.Println("Verify error: Public key is nil")
		return false
	}
	hashed := HashData(data)
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
	err := rsa.VerifyPSS(publicKey, crypto.SHA256, hashed, signature, opts)
	if err != nil {
		log.Printf("Signature verification failed: %v", err)
		return false
	}
	return true
}

func GetRequestSignatureData(request *proto.Request) []byte {
	if request == nil || request.Transaction == nil {
		return nil
	}
	tx := request.Transaction
	return []byte(fmt.Sprintf("%s:%s:%d:%d:%s",
		tx.GetFromClientId(), tx.GetToClientId(), tx.GetAmount(),
		request.GetTimestamp(), request.GetClientId(),
	))
}

func SignRequest(request *proto.Request, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := GetRequestSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil request or transaction")
	}
	return Sign(data, privateKey)
}

func VerifyRequest(request *proto.Request, publicKey *rsa.PublicKey) bool {
	data := GetRequestSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}

func GetPrePrepareSignatureData(request *proto.PrePrepareRequest) []byte {
	if request == nil {
		return nil
	}

	return []byte(fmt.Sprintf("%d%d%x",
		request.GetView(), request.GetSequenceNumber(), request.GetDigest(),
	))
}

func SignPrePrepare(request *proto.PrePrepareRequest, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := GetPrePrepareSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil PrePrepareMsg")
	}
	return Sign(data, privateKey)
}

func VerifyPrePrepare(request *proto.PrePrepareRequest, publicKey *rsa.PublicKey) bool {
	data := GetPrePrepareSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}

func getPrepareSignatureData(request *proto.PrepareRequest) []byte {
	if request == nil {
		return nil
	}

	return []byte(fmt.Sprintf("%d%d%s%x",
		request.GetView(), request.GetSequenceNumber(), request.GetReplicaId(), request.GetDigest(),
	))
}

func SignPrepare(request *proto.PrepareRequest, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := getPrepareSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil PrepareMsg")
	}
	return Sign(data, privateKey)
}

func VerifyPrepare(request *proto.PrepareRequest, publicKey *rsa.PublicKey) bool {
	data := getPrepareSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}

func getCommitSignatureData(request *proto.CommitRequest) []byte {
	if request == nil {
		return nil
	}

	return []byte(fmt.Sprintf("%d%d%x%s",
		request.GetView(), request.GetSequenceNumber(), request.GetDigest(), request.GetReplicaId(),
	))
}

func SignCommit(request *proto.CommitRequest, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := getCommitSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil CommitRequest")
	}
	return Sign(data, privateKey)
}

func VerifyCommit(request *proto.CommitRequest, publicKey *rsa.PublicKey) bool {
	data := getCommitSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}

func getReplySignatureData(reply *proto.Reply) []byte {
	if reply == nil {
		return nil
	}

	return []byte(fmt.Sprintf("%d%d%s%t%s",
		reply.GetView(), reply.GetTimestamp(), reply.GetClientId(), reply.GetResult(),
		reply.GetReplicaId(),
	))
}

func SignReply(reply *proto.Reply, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := getReplySignatureData(reply)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil Reply")
	}
	return Sign(data, privateKey)
}

func VerifyReply(reply *proto.Reply, publicKey *rsa.PublicKey) bool {
	data := getReplySignatureData(reply)
	if data == nil || reply.Signature == nil {
		return false
	}
	return Verify(data, reply.Signature, publicKey)
}

func HashReproposalSet(reqs []*proto.PrePrepareRequest) []byte {
	if len(reqs) == 0 {
		return HashData(nil)
	}
	var b bytes.Buffer
	for _, req := range reqs {
		b.Write(req.GetDigest())
	}
	return HashData(b.Bytes())
}

func HashPreparedProofSet(proofs []*proto.PreparedProof) []byte {
	if len(proofs) == 0 {
		return HashData(nil)
	}
	var b bytes.Buffer
	for _, proof := range proofs {
		if proof.GetPrePrepare() != nil {
			b.Write(proof.GetPrePrepare().GetDigest())
		}
		if proof.GetPrepareCert() != nil {
			b.Write(proof.GetPrepareCert().GetDigest())
		}
	}
	return HashData(b.Bytes())
}

func GetViewChangeSignatureData(request *proto.ViewChangeRequest) []byte {
	if request == nil {
		return nil
	}
	// The signature commits to the view, replica, and the digest of the proof set
	return []byte(fmt.Sprintf("%d:%s:%x",
		request.GetView(), request.GetReplicaId(), request.GetProofDigest(),
	))
}

func SignViewChange(request *proto.ViewChangeRequest, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := GetViewChangeSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil ViewChangeRequest")
	}
	return Sign(data, privateKey)
}

func VerifyViewChange(request *proto.ViewChangeRequest, publicKey *rsa.PublicKey) bool {
	data := GetViewChangeSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}

func GetNewViewSignatureData(request *proto.NewViewRequest) []byte {
	if request == nil {
		return nil
	}
	// The signature commits to the view, replica, and the digest of the re-proposal set
	return []byte(fmt.Sprintf("%d:%s:%x",
		request.GetView(), request.GetReplicaId(), request.GetOsetDigest(),
	))
}

func SignNewView(request *proto.NewViewRequest, privateKey *rsa.PrivateKey) ([]byte, error) {
	data := GetNewViewSignatureData(request)
	if data == nil {
		return nil, fmt.Errorf("cannot sign nil NewViewRequest")
	}
	return Sign(data, privateKey)
}

func VerifyNewView(request *proto.NewViewRequest, publicKey *rsa.PublicKey) bool {
	data := GetNewViewSignatureData(request)
	if data == nil || request.Signature == nil {
		return false
	}
	return Verify(data, request.Signature, publicKey)
}
