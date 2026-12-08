/*
Copyright (C) Namecoin developers

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package main

import (
	"cmp"
	"crypto/rand"
	"encoding/gob"
	"flag"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/contrasub"
)

var domainCount = flag.Int("count", -1, "Number of subdomains to use in the benchmark")
var childPath = flag.String("childpath", "", "Path of the executable used for more efficient grinding parallelism, an empty string means using goroutines")
var nonces = flag.Int("nonces", -1, "Number of nonces to test in the nonce benchmark")

func Benchmark_time(b *testing.B) {
	var records []ncasn.HiddenDomainRecord

	for i := 0; i < *domainCount; i++ {
		record := ncasn.HiddenDomainRecord{
			RecordData: ncasn.RecordUnion{
				A: &ncasn.A{
					Target: []byte{0, 0, 0, byte(i)},
				},
			},
		}
		record.SetName(strconv.Itoa(i))
		records = append(records, record)
	}

	zone := ncasn.Zone{Records: ncasn.RecordsUnion{Hidden: records}}

	var path *string
	if *childPath != "" {
		path = childPath
	}

	for b.Loop() {
		err := contrasub.PreProcess(&zone, &contrasub.Opts{Threads: runtime.GOMAXPROCS(0), BinaryPath: path})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func spawnChild(zone ncasn.Zone, nonces int, subCount int) (*exec.Cmd, error) {
	nonceSize := 8
	zone.Nonce = make([]byte, nonceSize)

	// Benchmark user input is assumed to not be malicious.
	// nolint: gosec
	cmd := exec.Command(*childPath, strconv.Itoa(nonces))
	cmd.Stderr = os.Stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}

	err = cmd.Start()
	if err != nil {
		return nil, err
	}

	encoder := gob.NewEncoder(stdin)

	err = encoder.Encode(subCount)
	if err != nil {
		return nil, err
	}

	err = encoder.Encode(zone.Records.Hidden)
	if err != nil {
		return nil, err
	}

	return cmd, nil
}

func spawnGoroutine(zone ncasn.Zone, nonces int, subCount int, wg *sync.WaitGroup) {
	nonceSize := 8
	zone.Nonce = make([]byte, nonceSize)

	slices.SortFunc(zone.Records.Hidden, func(a ncasn.HiddenDomainRecord, b ncasn.HiddenDomainRecord) int {
		return cmp.Compare(*a.NameString(), *b.NameString())
	})

	wg.Go(func() {
		ctx := contrasub.NewGrindCtx(subCount)

		for range nonces {
			rand.Read(zone.Nonce)
			contrasub.TestNonceWithCtx(&zone, subCount, ctx)
		}
	})
}

func Benchmark_nonces(b *testing.B) {
	var records []ncasn.HiddenDomainRecord

	for i := 0; i < *domainCount; i++ {
		record := ncasn.HiddenDomainRecord{
			RecordData: ncasn.RecordUnion{
				A: &ncasn.A{
					Target: []byte{0, 0, 0, byte(i)},
				},
			},
		}
		record.SetName(strconv.Itoa(i))
		records = append(records, record)
	}

	zone := ncasn.Zone{Records: ncasn.RecordsUnion{Hidden: records}}
	subCount := contrasub.GetUniqueSubNames(records)

	procs := runtime.GOMAXPROCS(0)
	perProcess := *nonces / procs

	if *childPath == "" {
		var wg sync.WaitGroup

		b.ResetTimer()

		for range procs {
			spawnGoroutine(zone, perProcess, subCount, &wg)
		}

		wg.Wait()
	} else {
		var handles []*exec.Cmd

		b.ResetTimer()

		for range procs {
			cmd, err := spawnChild(zone, perProcess, subCount)
			if err != nil {
				b.Fatal(err)
			}

			handles = append(handles, cmd)
		}

		for _, handle := range handles {
			err := handle.Wait()
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}
