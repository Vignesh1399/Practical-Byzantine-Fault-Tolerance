package main

import (
	"crypto/rsa"
	"pbft/proto"
	"sync"
	"time"
)

type ClientServer struct {
	proto.UnimplementedClientListenerServer
	Clients    map[string]*ClientInstance
	ListenAddr string
	nodeKeys   map[string]*rsa.PublicKey
	Mu         sync.RWMutex
}

type ClientInstance struct {
	Id              string
	Timeout         time.Duration
	PrivateKey      *rsa.PrivateKey
	Mu              sync.Mutex
	PendingRequests map[int64]chan *proto.Reply
}
