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

package contrasub

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"maps"
	"reflect"
	"slices"

	"github.com/namecoin/ncasn"
	"golang.org/x/crypto/blake2s"
)

func GetUniqueSubNames(records []ncasn.HiddenDomainRecord) int {
	subs := []string{}
	for _, record := range records {
		if !slices.Contains(subs, *record.NameString()) {
			subs = append(subs, *record.NameString())
		}
	}

	return len(subs)
}

// GetUniqueSubIndices returns the number of records where Boundary is true.
func GetUniqueSubIndices(records []ncasn.HiddenDomainRecord) int {
	if len(records) == 0 {
		return 0
	}

	subs := 1

	for _, record := range records {
		if record.Boundary {
			subs++
		}
	}

	return subs
}

// CalculateIndex returns the contrasub index derived of a subdomain with a given zone's nonce.
func CalculateIndex(zone *ncasn.Zone, sub string) (uint16, error) {
	if zone.Nonce == nil {
		return 0, ErrNotHidden
	}

	return CalculateIndexWithCount(zone, sub, GetUniqueSubIndices(zone.Records.Hidden))
}

var prefixBytes = []byte("Contrasub-NMC:")

// CalculateIndexWithCount allows the caller to provide the number of unique subdomains to avoid redundantly calculating it in a loop.
func CalculateIndexWithCount(zone *ncasn.Zone, sub string, count int) (uint16, error) {
	if zone.Nonce == nil {
		return 0, ErrNotHidden
	}

	return calculateIndexWithState(zone, sub, count, nil), nil
}

func calculateIndexWithState(zone *ncasn.Zone, sub string, count int, slice []byte) uint16 {
	nonceSize := 8

	if slice == nil {
		slice = slices.Concat(prefixBytes, zone.Nonce, []byte(sub))
	} else {
		baseLen := len(prefixBytes) + nonceSize
		copy(slice[baseLen:], []byte(sub))
		slice = slice[:baseLen+len(sub)]
	}

	hash := blake2s.Sum256(slice)
	trunc := binary.BigEndian.Uint64(hash[:nonceSize])
	// Known to be positive at compile time
	cast := uint64(count) // nolint: gosec
	// count = cast is known to be less than 65535 at compile time
	index := uint16(trunc % cast) // nolint: gosec

	return index
}

func pollDone(done chan struct{}, counter *int) bool {
	threshold := 5
	if *counter != threshold {
		*counter++

		return false
	}

	*counter = 0

	select {
	case <-done:
		return true
	default:
		return false
	}
}

func testRecord(record *ncasn.HiddenDomainRecord, indices *[]uint16, zone *ncasn.Zone, subCount int, ctx []byte) bool {
	sub := *record.NameString()

	index := calculateIndexWithState(zone, sub, subCount, ctx)
	if slices.Contains(*indices, index) {
		return false
	}

	skip := false

	for _, alias := range record.GetAliases() {
		aliasIdx := calculateIndexWithState(zone, alias, subCount, ctx)
		if aliasIdx != index {
			skip = true

			break
		}
	}

	if skip {
		return false
	}

	*indices = append(*indices, index)

	return true
}

// SortRecords returns a copy of the records argument sorted by the value retrieved from the mapped argument by the record's subdomain,
// as well as setting the Boundary field of records that mark a subdomain transition to true.
func SortRecords(mapped map[string]uint16, records []ncasn.HiddenDomainRecord) []ncasn.HiddenDomainRecord {
	flipped := slices.Collect(maps.Keys(mapped))
	slices.SortFunc(flipped, func(a string, b string) int {
		return cmp.Compare(mapped[a], mapped[b])
	})

	sorted := []ncasn.HiddenDomainRecord{}

	for i, sub := range flipped {
		first := true

		for _, record := range records {
			if *record.NameString() != sub {
				continue
			}

			if first && i != 0 {
				first = false
				record.Boundary = true
			}

			sorted = append(sorted, record)
		}

		records = slices.DeleteFunc(records, func(record ncasn.HiddenDomainRecord) bool {
			return *record.NameString() == sub
		})
	}

	return sorted
}

type GrindContext struct {
	Data    []byte
	Indices []uint16
	Subs    []string
}

func NewGrindCtx(subCount int) GrindContext {
	nonceSize := 8
	maxSubSize := 247

	ret := GrindContext{
		Data:    make([]byte, len(prefixBytes)+nonceSize+maxSubSize),
		Indices: make([]uint16, 0, subCount),
		Subs:    make([]string, 0, subCount),
	}

	copy(ret.Data, prefixBytes)

	return ret
}

func grind(zone ncasn.Zone, subCount int, ret chan ncasn.Zone, quit chan struct{}) {
	invalid := true
	quitCounter := 0

	slices.SortFunc(zone.Records.Hidden, func(a ncasn.HiddenDomainRecord, b ncasn.HiddenDomainRecord) int {
		return cmp.Compare(*a.NameString(), *b.NameString())
	})

	ctx := NewGrindCtx(subCount)

	for invalid && !pollDone(quit, &quitCounter) {
		rand.Read(zone.Nonce)

		mapped := testNonce(&zone, subCount, quit, ctx)
		invalid = mapped == nil

		if !invalid {
			zone.Records.Hidden = SortRecords(mapped, zone.Records.Hidden)
		}
	}

	// Don't leak cancelled goroutines.
	if !invalid {
		ret <- zone
	}
}

// TestNonce checks if the zone's nonce produces no collisions between its records, except for possible aliases. The records must be sorted by their domains.
// subCount should be the return value of GetUniqueSubNames(zone.Records.Hidden).
// The return value is nil in the event of any undesired collisions, otherwise it is a map of subdomains to their indices.
func TestNonce(zone *ncasn.Zone, subCount int) map[string]uint16 {
	return testNonce(zone, subCount, nil, NewGrindCtx(subCount))
}

// TestNonceWithCtx checks if the zone's nonce produces no collisions between its records, except for possible aliases. The records must be sorted by their domains.
// subCount should be the return value of GetUniqueSubNames(zone.Records.Hidden).
// ctx should be the return value of NewGrindCtx().
// The return value is nil in the event of any undesired collisions, otherwise it is a map of subdomains to their indices.
func TestNonceWithCtx(zone *ncasn.Zone, subCount int, ctx GrindContext) map[string]uint16 {
	return testNonce(zone, subCount, nil, ctx)
}

func testNonce(zone *ncasn.Zone, subCount int, quit chan struct{}, ctx GrindContext) map[string]uint16 {
	copy(ctx.Data[len(prefixBytes):], zone.Nonce)
	ctx.Indices = ctx.Indices[:0]
	ctx.Subs = ctx.Subs[:0]

	quitCounter := 0

	var lastName string

	for i := range zone.Records.Hidden {
		if quit != nil && pollDone(quit, &quitCounter) {
			return nil
		}

		record := &zone.Records.Hidden[i]

		if i != 0 && lastName == *record.NameString() {
			continue
		}

		lastName = *record.NameString()
		ctx.Subs = append(ctx.Subs, lastName)

		if !testRecord(record, &ctx.Indices, zone, subCount, ctx.Data) {
			break
		}
	}

	if len(ctx.Indices) != subCount {
		return nil
	}

	mapped := make(map[string]uint16, subCount)
	for _, sub := range ctx.Subs {
		idx := calculateIndexWithState(zone, sub, subCount, ctx.Data)
		mapped[sub] = idx
	}

	return mapped
}

// Dedup removes duplicate records by adding them as aliases that will be subject to intentional collisions when grinding for a nonce, it modifies the zone in place.
func Dedup(zone *ncasn.Zone) {
	copied := []ncasn.HiddenDomainRecord{}

	for _, record := range zone.Records.Hidden {
		skip := false

		for i := range copied {
			if reflect.DeepEqual(record.RecordData, copied[i].RecordData) {
				skip = true

				if copied[i].NameString() != record.NameString() {
					copied[i].AddAlias(*record.NameString())
				}

				break
			}
		}

		if !skip {
			copied = append(copied, record)
		}
	}

	zone.Records.Hidden = copied
}

func getReferenceName(reference *ncasn.HiddenDomainRecord, base *string, name string) *string {
	data := reference.RecordData

	var target *string

	switch {
	case data.Alias != nil:
		target = data.Alias
	case data.Cname != nil:
		target = data.Cname
	default:
		return nil
	}

	if *target == name || (base != nil && *target == name+"."+*base) {
		return reference.NameString()
	}

	return nil
}

// Deref dereferences CNAME and ALIAS records by adding them as aliases that will be subject to intentional collisions when grinding for a nonce, it modifies the zone in place.
func Deref(zone *ncasn.Zone, base *string) {
	aliases := []string{}

	for i := range zone.Records.Hidden {
		record := &zone.Records.Hidden[i]
		name := *record.NameString()

		for _, reference := range zone.Records.Hidden {
			ref := getReferenceName(&reference, base, name)

			if ref == nil {
				continue
			}

			record.AddAlias(*ref)
			aliases = append(aliases, *ref)
		}
	}

	zone.Records.Hidden = slices.DeleteFunc(zone.Records.Hidden, func(elem ncasn.HiddenDomainRecord) bool {
		if elem.RecordData.Alias == nil && elem.RecordData.Cname == nil {
			return false
		}

		return slices.Contains(aliases, *elem.NameString())
	})
}

type Opts struct {
	Deref      bool
	Dedup      bool
	Base       *string
	Threads    int
	BinaryPath *string
}

func startGoroutines(zone ncasn.Zone, subCount int, threads int) ncasn.Zone {
	channel := make(chan ncasn.Zone)
	done := make(chan struct{})

	for range threads {
		copied := zone
		nonceSize := 8
		copied.Nonce = make([]byte, nonceSize)
		records := make([]ncasn.HiddenDomainRecord, len(copied.Records.Hidden))
		copy(records, copied.Records.Hidden)

		copied.Records.Hidden = records
		go grind(copied, subCount, channel, done)
	}

	ret := <-channel

	close(done)

	return ret
}

// PreProcess applies contrasub processing (e.g., deduplication, CNAME dereferencing, nonce grinding, etc) to a zone, as specified by the opts argument.
func PreProcess(zone *ncasn.Zone, opts *Opts) error {
	if zone.Records.Hidden == nil {
		return ErrNotHidden
	}

	if opts.Dedup {
		Dedup(zone)
	}

	if opts.Deref {
		Deref(zone, opts.Base)
	}

	subCount := GetUniqueSubNames(zone.Records.Hidden)

	if opts.BinaryPath == nil {
		*zone = startGoroutines(*zone, subCount, opts.Threads)
	} else {
		ret, err := spawnSubprocesses(*zone, subCount, opts.Threads, *opts.BinaryPath)
		if err != nil {
			return err
		}

		*zone = *ret
	}

	return nil
}

// MarshalRecords calls PreProcess(&zone, opts) immediately before ncasn.MarshalRecords(zone, encoding).
func MarshalRecords(zone ncasn.Zone, encoding ncasn.EncodingType, opts *Opts) ([]byte, error) {
	if err := PreProcess(&zone, opts); err != nil {
		return nil, err
	}

	return ncasn.MarshalRecords(zone, encoding)
}

// Lookup returns the records in zone that match the provided subdomain.
func Lookup(zone *ncasn.Zone, sub string) ([]ncasn.HiddenDomainRecord, error) {
	idx, err := CalculateIndex(zone, sub)
	if err != nil {
		return nil, err
	}

	ret := []ncasn.HiddenDomainRecord{}

	var currIdx uint16

	for _, record := range zone.Records.Hidden {
		if currIdx > idx {
			break
		}

		if record.Boundary {
			currIdx++
		}

		if currIdx != idx {
			continue
		}

		ret = append(ret, record)
	}

	return ret, nil
}

// NewHiddenDomainRecord creates a HiddenDomainRecord with the provided data and name.
func NewHiddenDomainRecord(name string, data *ncasn.RecordUnion) ncasn.HiddenDomainRecord {
	ret := ncasn.HiddenDomainRecord{RecordData: *data}
	ret.SetName(name)

	return ret
}

// AddRecord adds the record to a zone that must not contain any visible domain records, and regenerates its indices.
func AddRecord(zone *ncasn.Zone, record *ncasn.HiddenDomainRecord, opts *Opts) error {
	if zone.Records.Visible != nil {
		return ErrVisibleRecordsPresent
	}

	zone.Records.Hidden = append(zone.Records.Hidden, *record)

	return PreProcess(zone, opts)
}
