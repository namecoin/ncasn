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
	"crypto/rand"
	"encoding/gob"
	"fmt"
	"os"

	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/contrasub"
)

func grind(zone *ncasn.Zone, subCount int) {
	nonceSize := 8
	zone.Nonce = make([]byte, nonceSize)

	invalid := true
	for invalid {
		rand.Read(zone.Nonce)

		mapped := contrasub.TestNonce(zone, subCount)
		invalid = mapped == nil

		if !invalid {
			zone.Records.Hidden = contrasub.SortRecords(mapped, zone.Records.Hidden)
		}
	}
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

	zone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Hidden: records,
		},
	}

	grind(&zone, subCount)

	encoder := gob.NewEncoder(os.Stdout)

	err = encoder.Encode(zone.Nonce)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	err = encoder.Encode(zone.Records.Hidden)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
