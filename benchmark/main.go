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
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/benchmark/blockchain"
	"github.com/namecoin/ncasn/benchmark/util"
	"github.com/namecoin/ncasn/benchmark/zone"
	"github.com/namecoin/ncasn/contrasub"
)

func main() {
	minArgs := 2
	if len(os.Args) < minArgs {
		fmt.Fprintln(os.Stderr, "No operation was provided")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "collect-nmc":
		err := collectNmc()
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
	case "run":
		benchmark(false)
	case "hidden":
		benchmark(true)
	default:
		fmt.Fprintln(os.Stderr, "invalid operation")
		os.Exit(1)
	}
}

func getHeights() (*uint64, *uint64, error) {
	var (
		minHeight *uint64
		maxHeight *uint64
	)

	minPos := 4
	maxPos := 5
	argLen := len(os.Args)

	if argLen > minPos {
		tmpMin, err := strconv.ParseUint(os.Args[minPos], 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid min height: %w", err)
		}

		minHeight = &tmpMin

		if argLen > maxPos {
			tmpMax, err := strconv.ParseUint(os.Args[maxPos], 10, 64)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid max height: %w", err)
			}

			maxHeight = &tmpMax
		}
	}

	return minHeight, maxHeight, nil
}

func cleanup(output *os.File) error {
	// Remove last comma
	curr, err := output.Seek(0, 1)
	if err != nil {
		return err
	}

	if curr != 1 {
		_, err = output.Seek(-1, 1)
		if err != nil {
			return err
		}
	}

	_, err = output.WriteString("]")

	return err
}

func collectNmc() error {
	argLen := len(os.Args)

	minArgs := 4
	if argLen < minArgs {
		return errors.New("not enough arguments")
	}

	cookie, err := blockchain.GetCookie()
	if err != nil {
		return err
	}

	ownerReadWrite := 0600
	// Passing untrusted arguments to a benchmark would be problematic anyway.
	output, err := os.OpenFile(os.Args[3], os.O_CREATE|os.O_TRUNC|os.O_RDWR, os.FileMode(ownerReadWrite)) // nolint: gosec
	if err != nil {
		return err
	}

	// Handling Close() failures is surely out of scope?
	defer output.Close() // nolint: errcheck

	_, err = output.WriteString("[")
	if err != nil {
		return err
	}

	minHeight, maxHeight, err := getHeights()
	if err != nil {
		return err
	}

	var next *string

	for {
		body, err := blockchain.ScanNames(next, *cookie)
		if err != nil {
			return err
		}

		next, err = blockchain.ProcessBody(body, output, *cookie, next == nil, minHeight, maxHeight)
		if err != nil {
			return err
		}

		if next == nil {
			break
		}
	}

	return cleanup(output)
}

type Result struct {
	Ratio    float64
	Coverage float64
	Count    int
}

type Results struct {
	Json    *Result
	Cbor    *Result
	Tor     *Result
	TypeLen int
}

// nolint: funlen
func runVisibleComparison(zone *util.Zone, encoding ncasn.EncodingType) (*Results, error) {
	cborCopy := []ncasn.VisibleDomainRecord{}
	torCopy := []ncasn.VisibleDomainRecord{}
	jsonCopy := []ncasn.VisibleDomainRecord{}

	for i := range zone.Zone.Records {
		if !slices.Contains(zone.Cbor.Ignored, &zone.Zone.Records[i]) {
			cborCopy = append(cborCopy, zone.Zone.Records[i].ToVisible())
		}

		if !slices.Contains(zone.Tor.Ignored, &zone.Zone.Records[i]) {
			torCopy = append(torCopy, zone.Zone.Records[i].ToVisible())
		}

		jsonCopy = append(jsonCopy, zone.Zone.Records[i].ToVisible())
	}

	cborZone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Visible: cborCopy,
		},
	}

	torZone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Visible: torCopy,
		},
	}

	jsonZone := ncasn.Zone{
		Info: zone.Zone.Info,
		Records: ncasn.RecordsUnion{
			Visible: jsonCopy,
		},
	}

	total := len(zone.Zone.Records)

	jsonEncoded, err := ncasn.MarshalRecords(jsonZone, encoding)
	if err != nil {
		return nil, err
	}

	jsonResult := Result{
		// + 1 to account for an extra byte used for schema versioning, see #4
		Ratio: float64(len(zone.Json)) / float64(len(jsonEncoded)+1),
		Count: total,
	}

	// Dummy for empty zones
	cborResult := Result{
		Ratio: 1.0,
		Count: 0,
	}
	torResult := cborResult

	if len(cborCopy) != 0 {
		cborEncoded, err := ncasn.MarshalRecords(cborZone, encoding)
		if err != nil {
			return nil, err
		}

		cborResult = Result{
			// + 1 to account for an extra byte used for schema versioning, see #4
			Ratio: float64(len(zone.Cbor.Data)) / float64(len(cborEncoded)+1),
			Count: len(cborCopy),
		}
	}

	if len(torCopy) != 0 {
		torEncoded, err := ncasn.MarshalRecords(torZone, encoding)
		if err != nil {
			return nil, err
		}

		torSum := 0
		for _, torRec := range zone.Tor.Data {
			torSum += len(torRec)
		}

		torResult = Result{
			Ratio: float64(torSum) / float64(len(torEncoded)),
			Count: len(torCopy),
		}
	}

	return &Results{
		Json:    &jsonResult,
		Cbor:    &cborResult,
		Tor:     &torResult,
		TypeLen: len(jsonEncoded) + 1,
	}, nil
}

// nolint: cyclop, funlen
func runHiddenComparison(zone *util.Zone, encoding ncasn.EncodingType) (*Results, error) {
	cborCopy := []ncasn.HiddenDomainRecord{}
	torCopy := []ncasn.HiddenDomainRecord{}
	jsonCopy := []ncasn.HiddenDomainRecord{}

	addedSubs := []string{}
	for i := range zone.Zone.Records {
		// Excessive unique subdomains make nonce generation prohibitively expensive for this much data
		if len(addedSubs) >= 20 && !slices.Contains(addedSubs, zone.Zone.Records[i].Name) {
			continue
		}

		if !slices.Contains(zone.Cbor.Ignored, &zone.Zone.Records[i]) {
			cborCopy = append(cborCopy, zone.Zone.Records[i].ToHidden())
		}

		if !slices.Contains(zone.Tor.Ignored, &zone.Zone.Records[i]) {
			torCopy = append(torCopy, zone.Zone.Records[i].ToHidden())
		}

		jsonCopy = append(jsonCopy, zone.Zone.Records[i].ToHidden())
		if !slices.Contains(addedSubs, zone.Zone.Records[i].Name) {
			addedSubs = append(addedSubs, zone.Zone.Records[i].Name)
		}
	}

	threshold := 2
	if len(addedSubs) < threshold {
		return runVisibleComparison(zone, encoding)
	}

	cborZone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Hidden: cborCopy,
		},
	}

	torZone := ncasn.Zone{
		Records: ncasn.RecordsUnion{
			Hidden: torCopy,
		},
	}

	jsonZone := ncasn.Zone{
		Info: zone.Zone.Info,
		Records: ncasn.RecordsUnion{
			Hidden: jsonCopy,
		},
	}

	total := len(jsonCopy)

	opts := &contrasub.Opts{
		Deref:   true,
		Base:    &zone.Base,
		Threads: runtime.GOMAXPROCS(0),
	}

	jsonEncoded, err := contrasub.MarshalRecords(jsonZone, encoding, opts)
	if err != nil {
		return nil, err
	}

	contrasubCorrection := 8

	ncasnCorrection := 1

	jsonResult := Result{
		// + 1 to account for an extra byte used for schema versioning, see #4
		// + 8 to account for contrasub nonce
		Ratio: float64(len(zone.Json)+contrasubCorrection) / float64(len(jsonEncoded)+ncasnCorrection),
		Count: total,
	}

	// Dummy for empty zones
	cborResult := Result{
		Ratio: 1.0,
		Count: 0,
	}
	torResult := cborResult

	if len(cborCopy) != 0 {
		cborEncoded, err := contrasub.MarshalRecords(cborZone, encoding, opts)
		if err != nil {
			return nil, err
		}

		cborResult = Result{
			// + 1 to account for an extra byte used for schema versioning, see #4
			// + 8 to account for contrasub nonce
			Ratio: float64(len(zone.Cbor.Data)+contrasubCorrection) / float64(len(cborEncoded)+ncasnCorrection),
			Count: len(cborCopy),
		}
	}

	if len(torCopy) != 0 {
		torEncoded, err := contrasub.MarshalRecords(torZone, encoding, opts)
		if err != nil {
			return nil, err
		}

		torSum := 0
		for _, torRec := range zone.Tor.Data {
			torSum += len(torRec)
		}

		torResult = Result{
			Ratio: float64(torSum) / float64(len(torEncoded)),
			Count: len(torCopy),
		}
	}

	return &Results{
		Json:    &jsonResult,
		Cbor:    &cborResult,
		Tor:     &torResult,
		TypeLen: len(jsonEncoded) + 1,
	}, nil
}

func weightedAverage(results []Results) Results {
	var (
		jsonResult Result
		torResult  Result
		cborResult Result
	)

	typeLen := 0

	for _, result := range results {
		jsonCount := float64(result.Json.Count)
		jsonResult.Ratio += result.Json.Ratio * jsonCount
		jsonResult.Count += result.Json.Count

		torCount := float64(result.Tor.Count)
		torResult.Ratio += result.Tor.Ratio * torCount
		torResult.Count += result.Tor.Count

		cborCount := float64(result.Cbor.Count)
		cborResult.Ratio += result.Cbor.Ratio * cborCount
		cborResult.Count += result.Cbor.Count

		typeLen += result.TypeLen
	}

	jsonCount := float64(jsonResult.Count)
	jsonResult.Ratio /= jsonCount
	jsonResult.Coverage = 1.0

	torCount := float64(torResult.Count)
	torResult.Ratio /= torCount
	torResult.Coverage = torCount / jsonCount

	cborCount := float64(cborResult.Count)
	cborResult.Ratio /= cborCount
	cborResult.Coverage = cborCount / jsonCount

	return Results{Json: &jsonResult, Tor: &torResult, Cbor: &cborResult, TypeLen: typeLen}
}

func printZoneCoverage(fromFiles []util.Zone, fromChain []util.Zone) {
	fileAcc := float64(0)
	for _, zone := range fromFiles {
		fileAcc += zone.Coverage
	}

	fmt.Printf("Zone file coverage: %.2f\n", fileAcc/float64(len(fromFiles)))

	chainAcc := float64(0)
	for _, zone := range fromChain {
		chainAcc += zone.Coverage
	}

	fmt.Printf("Blockchain coverage: %.2f\n", chainAcc/float64(len(fromChain)))
}

func compareBin(zones []util.Zone, encoding ncasn.EncodingType, aper int, uper int, hidden bool) int {
	var results []Results

	for _, zone := range zones {
		var (
			result *Results
			err    error
		)
		if hidden {
			result, err = runHiddenComparison(&zone, encoding)
		} else {
			result, err = runVisibleComparison(&zone, encoding)
		}

		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}

		results = append(results, *result)
	}

	final := weightedAverage(results)

	fmt.Println("Format: Size ratio | Record coverage | Record count")
	fmt.Printf("JSON: %.5f | %.2f | %d\n", final.Json.Ratio, final.Json.Coverage, final.Json.Count)
	fmt.Printf("Tor: %.5f | %.2f | %d\n", final.Tor.Ratio, final.Tor.Coverage, final.Tor.Count)
	fmt.Printf("CBOR: %.5f | %.2f | %d\n", final.Cbor.Ratio, final.Cbor.Coverage, final.Cbor.Count)

	if aper != -1 {
		fmt.Printf("APER: %.5f | %.2f | %d\n", float64(aper)/float64(final.TypeLen), 1.0, final.Json.Count)

		if uper != -1 {
			fmt.Printf("UPER: %.5f | %.2f | %d\n", float64(uper)/float64(final.TypeLen), 1.0, final.Json.Count)
		}
	}

	return final.TypeLen
}

func typesFromZone(zone *util.Zone) []string {
	var ret []string

	records := zone.Zone.Records
	for _, record := range records {
		ref := reflect.ValueOf(record.RecordData)
		choice := ncasn.GetChoice(ref)
		name := ref.Type().Field(int(choice)).Name

		if record.RecordData.Generic != nil {
			name += "-" + dns.TypeToString[record.RecordData.Generic.Type]
		}

		ret = append(ret, name)

		if record.Name != "" {
			ret = append(ret, "map")
		}
	}

	slices.Sort(ret)
	ret = slices.Compact(ret)

	for _, unknown := range zone.UnknownJson {
		ret = append(ret, "JSON-"+unknown)
	}

	return ret
}

func compareEncoding(zones []util.Zone, encoding ncasn.EncodingType, bin bool, aper []int, uper []int, hidden bool) []int {
	fmt.Println(encoding.String(), "benchmark results:")

	if !bin {
		aperUnit := -1
		uperUnit := -1

		if aper != nil {
			aperUnit = aper[0]

			if uper != nil {
				uperUnit = uper[0]
			}
		}

		return []int{compareBin(zones, encoding, aperUnit, uperUnit, hidden)}
	}

	bins := map[string][]util.Zone{}

	for _, zone := range zones {
		types := "(" + strings.Join(typesFromZone(&zone), ", ") + ")"
		bins[types] = append(bins[types], zone)
	}

	keys := make([]string, 0, len(bins))
	for k := range bins {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	var ret []int

	for i, k := range keys {
		bin := bins[k]
		fmt.Println("Bin", k)

		aperUnit := -1
		uperUnit := -1

		if aper != nil {
			aperUnit = aper[i]
			if uper != nil {
				uperUnit = uper[i]
			}
		}

		ret = append(ret, compareBin(bin, encoding, aperUnit, uperUnit, hidden))

		if i != len(keys)-1 {
			fmt.Println()
		}
	}

	return ret
}

func benchmark(hidden bool) {
	minArgs := 4
	if len(os.Args) < minArgs {
		fmt.Fprintln(os.Stderr, "Insufficient arguments")
		os.Exit(1)
	}

	zones, err := zone.ReadZones(os.Args[2], hidden)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	fromChain, err := blockchain.JsonFileToZones(os.Args[3], hidden)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	binPos := 4
	bin := len(os.Args) > binPos && os.Args[binPos] == "bin"

	aggregated := slices.Concat(zones, fromChain)

	printZoneCoverage(zones, fromChain)
	fmt.Println()

	aper := compareEncoding(aggregated, ncasn.APER, bin, nil, nil, hidden)

	fmt.Println()

	uper := compareEncoding(aggregated, ncasn.UPER, bin, aper, nil, hidden)

	fmt.Println()
	compareEncoding(aggregated, ncasn.MixedRadix, bin, aper, uper, hidden)
}
