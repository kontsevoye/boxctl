// The isolated guest uses this UDP peer to retain one socket while a Linux
// output filter rejects writes with EPERM. It records each write attempt and
// forwards received payloads to stdout for independent origin byte counts.
package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: flowpeer local peer payload")
	}
	local, err := net.ResolveUDPAddr("udp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	peer, err := net.ResolveUDPAddr("udp", os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	socket, err := net.ListenUDP("udp", local)
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()
	go func() {
		payload := []byte(os.Args[3] + "\n")
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			if _, err := socket.WriteToUDP(payload, peer); err == nil {
				fmt.Fprintln(os.Stderr, "sent")
			} else if errors.Is(err, syscall.EPERM) {
				fmt.Fprintln(os.Stderr, "denied")
			} else {
				log.Fatal(err)
			}
		}
	}()
	var buffer [512]byte
	for {
		n, from, err := socket.ReadFromUDP(buffer[:])
		if err != nil {
			log.Fatal(err)
		}
		if from.Port == peer.Port && from.IP.Equal(peer.IP) {
			if _, err := os.Stdout.Write(buffer[:n]); err != nil {
				log.Fatal(err)
			}
		}
	}
}
