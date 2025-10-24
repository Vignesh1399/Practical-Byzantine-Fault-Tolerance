package utils

import (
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

	return []byte(fmt.Sprintf("%d%d%x",
		request.GetView(), request.GetSequenceNumber(), request.GetDigest(),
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

	return []byte(fmt.Sprintf("%d%d%x",
		request.GetView(), request.GetSequenceNumber(), request.GetDigest(),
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

	return []byte(fmt.Sprintf("%d%d%s%t",
		reply.GetView(), reply.GetTimestamp(), reply.GetClientId(), reply.GetResult(),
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
