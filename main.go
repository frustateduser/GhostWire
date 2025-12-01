// File: main.go (UPDATED)
package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 ghostwire bpf/ghostwire.c

import (
    "bytes"
    "encoding/binary"
	"log"
	"os"
	"os/signal"
	"syscall"
    "fmt"
    "time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
    "github.com/cilium/ebpf/perf"
)

// Define the data structure matching the C struct event
type event struct {
    PID  uint32
    Comm [16]byte
}

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	objs := ghostwireObjects{}
	if err := loadGhostwireObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	kp, err := link.Kprobe("sys_execve", objs.KprobeExecve, nil)
	if err != nil {
		log.Fatalf("opening kprobe: %v", err)
	}
	defer kp.Close()

	log.Println("👻 GhostWire is active! Analyzing commands... (Press Ctrl+C to exit)")

    rd, err := perf.NewReader(objs.Events, os.Getpagesize())
    if err != nil {
        log.Fatalf("creating perf reader: %v", err)
    }
    defer rd.Close()

    // Listen for events
    go func() {
        var eventData event
        
        for {
            record, err := rd.Read()
            if err != nil {
                // Fixed error check
                if err == perf.ErrClosed { 
                    return
                }
                log.Printf("reading from perf event reader: %v", err)
                continue
            }

            // Decode the binary data sent from the BPF program
            if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &eventData); err != nil {
                log.Printf("decoding event data: %v", err)
                continue
            }
            
            commStr := string(bytes.Trim(eventData.Comm[:], "\x00"))
            
            fmt.Printf("[%s] 🚨 PID: %d executed: **%s**\n", 
                time.Now().Format("15:04:05"), 
                eventData.PID, 
                commStr,
            )
        }
    }()

	// Block until Ctrl+C
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	<-stopper
}