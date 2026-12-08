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
	"fmt"
	"os"
	"slices"
	"strconv"

	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/contrasub"
)

func grind(zone *ncasn.Zone, subCount int) {
	ctx := contrasub.NewGrindCtx(subCount)

	slices.SortFunc(zone.Records.Hidden, func(a ncasn.HiddenDomainRecord, b ncasn.HiddenDomainRecord) int {
		return cmp.Compare(*a.NameString(), *b.NameString())
	})

	invalid := true
	for invalid {
		rand.Read(zone.Nonce)

		mapped := contrasub.TestNonceWithCtx(zone, subCount, ctx)
		invalid = mapped == nil

		if !invalid {
			zone.Records.Hidden = contrasub.SortRecords(mapped, zone.Records.Hidden)
		}
	}
}

// grindNonces tests an arbitrary number of nonces, mainly useful for benchmarking.
func grindNonces(zone *ncasn.Zone, subCount int, n int64) {
	ctx := contrasub.NewGrindCtx(subCount)

	slices.SortFunc(zone.Records.Hidden, func(a ncasn.HiddenDomainRecord, b ncasn.HiddenDomainRecord) int {
		return cmp.Compare(*a.NameString(), *b.NameString())
	})

	for range n {
		rand.Read(zone.Nonce)
		contrasub.TestNonceWithCtx(zone, subCount, ctx)
	}
}

func sendResults(nonce []byte, records []ncasn.HiddenDomainRecord) error {
	encoder := gob.NewEncoder(os.Stdout)

	err := encoder.Encode(nonce)
	if err != nil {
		return err
	}

	err = encoder.Encode(records)
	if err != nil {
		return err
	}

	return nil
}

func main() {
	decoder := gob.NewDecoder(os.Stdin)

	var subCount int

	err := decoder.Decode(&subCount)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var records []ncasn.HiddenDomainRecord

	err = decoder.Decode(&records)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	nonceSize := 8

	zone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Hidden: records,
		},
		Nonce: make([]byte, nonceSize),
	}

	argCount := 2

	var nonces int64 = -1

	if len(os.Args) == argCount {
		arg, err := strconv.ParseInt(os.Args[1], 10, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

		nonces = arg
	}

	if nonces != -1 {
		grindNonces(&zone, subCount, nonces)

		return
	}

	grind(&zone, subCount)

	err = sendResults(zone.Nonce, zone.Records.Hidden)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
