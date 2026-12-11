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

package contrasub_test

import (
	"flag"
	"reflect"
	"testing"

	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/contrasub"
)

var childPath = flag.String("childpath", "", "Child path to use for parallelism")

// nolint: cyclop, funlen
func Test_e2e(t *testing.T) {
	records1 := []ncasn.HiddenDomainRecord{
		contrasub.NewHiddenDomainRecord("1", &ncasn.RecordUnion{A: &ncasn.A{Target: []byte{0, 0, 0, 0}}}),
		contrasub.NewHiddenDomainRecord("1", &ncasn.RecordUnion{A: &ncasn.A{Target: []byte{0, 0, 0, 2}}}),
	}
	record2 := contrasub.NewHiddenDomainRecord("2", &ncasn.RecordUnion{A: &ncasn.A{Target: []byte{0, 0, 0, 1}}})
	record3 := contrasub.NewHiddenDomainRecord("3", &ncasn.RecordUnion{A: &ncasn.A{Target: []byte{0, 0, 0, 3}}})

	cname := "1"
	zone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Hidden: []ncasn.HiddenDomainRecord{
				records1[0],
				record2,
				records1[1],
				record3,
				contrasub.NewHiddenDomainRecord("4", &ncasn.RecordUnion{Cname: &cname}),
			},
		},
	}

	var childPathPtr *string
	if *childPath != "" {
		childPathPtr = childPath
	}

	encoded, err := contrasub.MarshalRecords(zone, ncasn.MixedRadix, &contrasub.Opts{
		Threads:    1,
		Deref:      true,
		BinaryPath: childPathPtr,
	})
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := ncasn.UnmarshalRecords(encoded, ncasn.MixedRadix)
	if err != nil {
		t.Fatal(err)
	}

	zone = *decoded

	lookup, err := contrasub.Lookup(&zone, "1")
	if err != nil {
		t.Fatal(err)
	}

	deref, err := contrasub.Lookup(&zone, "4")
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(lookup, deref) {
		t.Errorf("CNAME not dereferenced: %v != %v", lookup, deref)
	}

	if len(lookup) != len(records1) {
		t.Fatalf("Record set length mismatch: %d != %d", len(lookup), len(records1))
	}

	for i := range lookup {
		if !reflect.DeepEqual(lookup[i].RecordData, records1[i].RecordData) {
			t.Errorf("Records not equal: %v != %v", lookup[i].RecordData, records1[i].RecordData)
		}
	}

	lookup, err = contrasub.Lookup(&zone, "2")
	if err != nil {
		t.Fatal(err)
	}

	if len(lookup) != 1 {
		t.Fatalf("Wrong record set length: %d", len(lookup))
	}

	if !reflect.DeepEqual(lookup[0].RecordData, record2.RecordData) {
		t.Errorf("Record not equal: %v != %v", lookup[0].RecordData, record2.RecordData)
	}

	lookup, err = contrasub.Lookup(&zone, "3")
	if err != nil {
		t.Fatal(err)
	}

	if len(lookup) != 1 {
		t.Fatalf("Wrong record set length: %d", len(lookup))
	}

	if !reflect.DeepEqual(lookup[0].RecordData, record3.RecordData) {
		t.Errorf("Record not equal: %v != %v", lookup[0].RecordData, record3.RecordData)
	}
}
