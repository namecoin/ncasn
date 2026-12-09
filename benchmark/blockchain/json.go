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

package blockchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/miekg/dns"
	"github.com/namecoin/go-asn/mixedradix"
	"github.com/namecoin/ncasn"
	"github.com/namecoin/ncasn/benchmark/cbor"
	"github.com/namecoin/ncasn/benchmark/tor"
	"github.com/namecoin/ncasn/benchmark/util"
	"github.com/namecoin/ncasn/benchmark/zone"
)

func parseTypeOrSlice[E any](value any) ([]E, error) {
	typeOf := reflect.TypeOf(value)
	if typeOf == nil {
		return nil, errors.New("nil value")
	}

	expectedType := reflect.TypeFor[E]()

	switch typeOf {
	case expectedType:
		// Checked above.
		return []E{value.(E)}, nil // nolint: forcetypeassert
	case reflect.SliceOf(expectedType):
		// Ibid.
		return value.([]E), nil // nolint: forcetypeassert
	default:
		if typeOf.Kind() != reflect.Slice || typeOf.Elem().Kind() != reflect.Interface {
			return nil, fmt.Errorf("unexpected type %s != %s", typeOf.String(), expectedType.String())
		}

		// Handle encoding/json decoding things too generically as []any.
		var ret []E

		// Checked above.
		for _, elem := range value.([]any) { // nolint: forcetypeassert
			cast, ok := elem.(E)
			if !ok {
				return nil, errors.New("invalid element type")
			}

			ret = append(ret, cast)
		}

		return ret, nil
	}
}

// Short of giving every field type its own function, there probably isn't much that can be done here to get the complexity under the limit.
// nolint: gocognit, cyclop, funlen
func handleField(key string, value any, name string, skipped *int, parent map[string]any, unknown *[]string) ([]util.GenericNameRecord, error) {
	ret := []util.GenericNameRecord{}

	switch key {
	case "map":
		cast, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("non-object map value")
		}

		keys := make([]string, 0, len(cast))
		for kMap := range cast {
			keys = append(keys, kMap)
		}

		slices.Sort(keys)

		for _, kMap := range keys {
			if !mixedradix.IsValidDnsMatcher(kMap) {
				continue
			}

			vMap := cast[kMap]

			typeOf := reflect.TypeOf(vMap)
			if typeOf == nil {
				fmt.Println("nil value")

				continue
			}

			kind := typeOf.Kind()

			// default is used
			// nolint: exhaustive
			switch kind {
			case reflect.String:
				// Checked above.
				str := vMap.(string) // nolint: forcetypeassert

				ip := net.ParseIP(str)
				if ip == nil {
					fmt.Println("invalid subdomain IP address:", str)

					continue
				}

				ip = ip.To4()

				if ip == nil {
					fmt.Println("IPv6 but should be IPv4")

					continue
				}

				union := ncasn.RecordUnion{A: &ncasn.A{Target: ip}}

				ret = append(ret, util.GenericNameRecord{
					Name:       kMap,
					RecordData: union,
				})
			case reflect.Map:
				cast, ok := vMap.(map[string]any)
				if !ok {
					fmt.Println("invalid map kv types")

					continue
				}
				// Account for nondeterministic map iteration
				keys := make([]string, 0, len(cast))
				for key := range cast {
					keys = append(keys, key)
				}

				slices.Sort(keys)

				for _, kNested := range keys {
					vNested := cast[kNested]

					var relName string
					if len(name) == 0 {
						relName = kMap
					} else {
						relName = kMap + "." + name
					}

					nested, err := handleField(kNested, vNested, relName, skipped, cast, unknown)
					if err == nil {
						ret = append(ret, nested...)
					} else {
						fmt.Println("failed to parse subdomain:", err.Error())
					}
				}
			default:
				fmt.Println("invalid subdomain type:", kind.String())
			}
		}
	case "import":
		withSub, ok := value.([]any)
		if ok {
			leave := true

			for _, elemAny := range withSub {
				elem, ok := elemAny.([]any)
				if !ok {
					leave = false

					break
				}

				if len(elem) == 0 {
					continue
				}

				base, ok := elem[0].(string)
				if !ok || len(base) < 3 || len(base) > 63 {
					continue
				}

				if !mixedradix.IsValidChainName(base) {
					continue
				}

				var subPtr *string

				baseParts := 2
				if len(elem) >= baseParts {
					sub, ok := elem[1].(string)
					if !ok {
						continue
					}

					subPtr = &sub
				}

				ret = append(ret, util.GenericNameRecord{
					Name: name,
					RecordData: ncasn.RecordUnion{
						Import: &ncasn.Import{
							Name:      base,
							Subdomain: subPtr,
						},
					},
				})
			}

			if leave {
				break
			}
		}

		disamb, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("failed to parse import: %s", err.Error())
		}

		for _, elem := range disamb {
			if len(elem) < 3 || len(elem) > 63 {
				continue
			}

			if !mixedradix.IsValidChainName(elem) {
				continue
			}

			ret = append(ret, util.GenericNameRecord{
				Name: name,
				RecordData: ncasn.RecordUnion{
					Import: &ncasn.Import{
						Name: elem,
					},
				},
			})
		}
	case "ip":
		disamb, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ip: %s", err.Error())
		}

		for _, elem := range disamb {
			ip := net.ParseIP(elem)
			if ip == nil {
				return nil, fmt.Errorf("failed to parse ip: %s", elem)
			}

			ip = ip.To4()

			if ip == nil {
				return nil, errors.New("IPv6 but should be IPv4")
			}

			ret = append(ret, util.GenericNameRecord{
				Name:       name,
				RecordData: ncasn.RecordUnion{A: &ncasn.A{Target: ip}},
			})
		}
	case "ip6":
		disamb, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ip6: %s", err.Error())
		}

		for _, elem := range disamb {
			ip := net.ParseIP(elem)
			if ip == nil {
				return nil, fmt.Errorf("failed to parse ip6: %s", elem)
			}

			if strings.Contains(elem, ".") {
				return nil, errors.New("IPv4 but should be IPv6")
			}

			ret = append(ret, util.GenericNameRecord{
				Name:       name,
				RecordData: ncasn.RecordUnion{AAAA: &ncasn.AAAA{Bytes: ip}},
			})
		}
	case "alias":
		typeOf := reflect.TypeOf(value)
		if typeOf == nil {
			return nil, errors.New("nil value")
		}

		kind := typeOf.Kind()
		if kind != reflect.String {
			return nil, fmt.Errorf("invalid kind when parsing alias: %s", kind.String())
		}

		// Checked above.
		str := value.(string) // nolint: forcetypeassert
		if len(str) > 255 || !mixedradix.IsValidDnsName(str) {
			break
		}

		ret = append(ret, util.GenericNameRecord{
			Name: name,
			RecordData: ncasn.RecordUnion{
				Cname: &str,
			},
		})
	case "service":
		parsed, err := parseService(name, value)
		if err != nil {
			return nil, err
		}

		ret = append(ret, parsed...)
	case "srv":
		parsed, err := parseSrvs(name, value)
		if err != nil {
			return nil, err
		}

		ret = append(ret, parsed...)
	case "ds":
		oldSkipped := *skipped

		parsed, err := parseDs(name, value, skipped)
		if err != nil {
			if oldSkipped != *skipped {
				fmt.Println("unsupported DS record, falling back:", err.Error())

				parsed, err = parseGenericDs(name, value)
				if err != nil {
					return nil, err
				}

				ret = append(ret, parsed...)
			} else {
				return nil, err
			}
		}

		ret = append(ret, parsed...)
	case "txt":
		labels := strings.Split(name, ".")
		switch labels[0] {
		case "_dnslink":
			var sub string
			if len(labels) != 1 {
				sub = strings.TrimPrefix(name, "_dnslink.")
			}

			str, ok := value.(string)
			if !ok {
				return nil, errors.New("dnslink TXT record is not a string")
			}

			cut, ok := strings.CutPrefix(str, "dnslink=")
			if !ok {
				return nil, fmt.Errorf("invalid dnslink TXT record: %s", str)
			}

			if !strings.HasPrefix(cut, "/ipns/") {
				return nil, fmt.Errorf("Non-IPNS dnslink TXT record: %s", cut)
			}

			ipns, err := ncasn.IpnsToRecord(cut)
			if err != nil {
				return nil, fmt.Errorf("invalid IPNS TXT record: %s", err.Error())
			}

			ret = append(ret, util.GenericNameRecord{
				Name: sub,
				RecordData: ncasn.RecordUnion{
					Ipns: ipns,
				},
			})
		case "_tor":
			var sub string
			if len(labels) != 1 {
				sub = strings.TrimPrefix(name, "_tor.")
			}

			str, ok := value.(string)
			if !ok {
				return nil, errors.New("tor TXT record is not a string")
			}

			record, err := ncasn.OnionRecordFromDomain(str)
			if err != nil {
				return nil, err
			}

			ret = append(ret, util.GenericNameRecord{
				Name: sub,
				RecordData: ncasn.RecordUnion{
					Onion: record,
				},
			})
		default:
			parsed, err := parseTxt(name, value)
			if err != nil {
				return nil, fmt.Errorf("failed to parse TXT record: %s", err.Error())
			}

			ret = append(ret, parsed...)
		}
	case "tls":
		arr, ok := value.([]any)
		if !ok {
			return nil, errors.New("tls field is not an array")
		}

		for _, elem := range arr {
			nested, ok := elem.([]any)
			if !ok {
				return nil, errors.New("tls field is not an array of arrays")
			}

			oldSkipped := *skipped

			parsed, err := parseTlsaRecord(name, nested, skipped)
			if err != nil {
				fmt.Println("failed to parse TLSA record:", err.Error())

				if oldSkipped != *skipped {
					parsed, err = parseGenericTlsa(name, nested)
					if err == nil {
						ret = append(ret, *parsed)
					} else {
						fmt.Println("failed to parse TLSA record as Generic:", err.Error())
					}
				}

				continue
			}

			ret = append(ret, *parsed)
		}
	case "loc":
		records, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("invalid LOC type: %s", err.Error())
		}

		for _, record := range records {
			parsed, err := parseLocRecord(name, record)
			if err != nil {
				fmt.Println("failed to parse LOC record:", err.Error())

				continue
			}

			ret = append(ret, *parsed)
		}
	case "sshfp":
		records, ok := value.([]any)
		if !ok {
			return nil, errors.New("sshfp field is not a slice")
		}

		oldSkipped := *skipped
		for i, elem := range records {
			if oldSkipped != *skipped {
				parsed, err := parseGenericSshfp(name, records[i-1])
				if err == nil {
					ret = append(ret, *parsed)
				} else {
					fmt.Println("failed to parse generic SSHFP record:", err.Error())
				}
			}

			oldSkipped = *skipped

			record, ok := elem.([]any)
			if !ok {
				return nil, errors.New("sshfp field is not a slice of slices")
			}

			minValid := 3

			length := len(record)
			if length < minValid {
				fmt.Println("SSHFP record too short")

				continue
			}

			algo, err := parseUint8(record[0])
			if err != nil {
				fmt.Println("invalid SSHFP algorithm:", err.Error())

				continue
			}

			var maxSupported uint8 = 4
			if *algo < maxSupported {
				*skipped++

				fmt.Println("unsupported SSHFP algorithm:", *algo)

				continue
			}

			*algo -= 4

			digestType, err := parseUint8(record[1])
			if err != nil {
				fmt.Println("invalid digest algorithm:", err.Error())

				continue
			}

			var sha256Id uint8 = 2
			if *digestType != sha256Id {
				*skipped++

				fmt.Println("Non-SHA-256 SSHFP digest algorithm:", *digestType)

				continue
			}

			digest, ok := record[2].(string)
			if !ok {
				fmt.Println("SSHFP digest is not a string")

				continue
			}

			bytes, err := base64.StdEncoding.DecodeString(digest)
			if err != nil {
				fmt.Println("invalid SSHFP digest:", err.Error())

				continue
			}

			length = len(bytes)
			if length != sha256.Size {
				*skipped++

				fmt.Println("invalid SSHFP SHA-256 length:", length)

				continue
			}

			ret = append(ret, util.GenericNameRecord{
				Name: name,
				RecordData: ncasn.RecordUnion{
					Sshfp: &ncasn.SSHFP{
						KeyAlgoIndex: *algo,
						Fingerprint:  bytes,
					},
				},
			})
		}
	case "tor":
		records, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("invalid tor record type: %s", err.Error())
		}

		for _, record := range records {
			parsed, err := ncasn.OnionRecordFromDomain(record)
			if err != nil {
				fmt.Println("invalid onion domain:", err.Error())

				continue
			}

			ret = append(ret, util.GenericNameRecord{
				Name: name,
				RecordData: ncasn.RecordUnion{
					Onion: parsed,
				},
			})
		}
	case "i2p":
		records, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("invalid i2p record type: %s", err.Error())
		}

		for _, record := range records {
			old, ls2, err := ncasn.I2pRecordFromDomain(record)
			if err != nil {
				fmt.Println("invalid i2p domain:", err.Error())

				continue
			}

			ret = append(ret, util.GenericNameRecord{
				Name: name,
				RecordData: ncasn.RecordUnion{
					I2p:    old,
					I2pLs2: ls2,
				},
			})
		}
	case "freenet":
		str, ok := value.(string)
		if !ok {
			return nil, errors.New("freenet field is not a string")
		}

		parsed, err := ncasn.USKRecordFromKey(str)
		if err != nil {
			return nil, fmt.Errorf("invalid USK: %s", err.Error())
		}

		ret = append(ret, util.GenericNameRecord{
			Name: name,
			RecordData: ncasn.RecordUnion{
				Hyphanet: parsed,
			},
		})
	case "translate":
		str, ok := value.(string)
		if !ok {
			return nil, errors.New("translate field is not a string")
		}

		if len(str) > 255 || !mixedradix.IsValidDnsName(str) {
			break
		}

		ret = append(ret, util.GenericNameRecord{
			Name: name,
			RecordData: ncasn.RecordUnion{
				Dname: &str,
			},
		})
	case "ns", "dns":
		records, err := parseTypeOrSlice[string](value)
		if err != nil {
			return nil, fmt.Errorf("invalid ns/dns record type: %s", err.Error())
		}

		replace := []string{}
		nsIdx := 0

		for _, record := range records {
			// Handle malformed records pointing to IP addresses
			ip := net.ParseIP(record)
			if ip != nil {
				v4 := ip.To4()
				if v4 == nil {
					ret = append(ret, util.GenericNameRecord{
						Name: name,
						RecordData: ncasn.RecordUnion{
							Ns: &ncasn.NS{
								Ip: &ncasn.NSIP{
									AAAA: &ncasn.AAAA{
										Bytes: ip,
									},
								},
							},
						},
					})
				} else {
					ret = append(ret, util.GenericNameRecord{
						Name: name,
						RecordData: ncasn.RecordUnion{
							Ns: &ncasn.NS{
								Ip: &ncasn.NSIP{
									A: &ncasn.A{
										Target: v4,
									},
								},
							},
						},
					})
				}

				replace = append(replace, fmt.Sprint("ns", nsIdx))
				nsIdx++

				continue
			}

			if len(record) > 255 || !mixedradix.IsValidDnsName(record) {
				continue
			}

			ret = append(ret, util.GenericNameRecord{
				Name: name,
				RecordData: ncasn.RecordUnion{
					Ns: &ncasn.NS{
						String: &record,
					},
				},
			})

			replace = append(replace, record)
		}

		switch len(replace) {
		case 0:
			// Nothing
		case 1:
			parent[key] = replace[0]
		default:
			parent[key] = replace
		}
	case "o":
		arr, ok := value.([]any)
		if !ok {
			return nil, errors.New("o field is not a slice")
		}

		for _, elem := range arr {
			record, ok := elem.([]any)
			if !ok {
				return nil, errors.New("o field is not a slice of slices")
			}

			minValid := 2
			if len(record) < minValid {
				fmt.Println("Arbitrary record is too short")

				continue
			}

			typeId, err := parseUint16(record[0])
			if err != nil {
				fmt.Println("invalid record type:", err.Error())

				continue
			}

			prohib := []uint16{
				dns.TypeNS,
				dns.TypeCNAME,
				dns.TypeSOA,
				dns.TypeDNAME,
				dns.TypeDS,
				dns.TypeRRSIG,
				dns.TypeNSEC,
				dns.TypeNSEC3,
			}
			if slices.Contains(prohib, *typeId) {
				fmt.Println("unsupported arbitrary record type:", *typeId)

				continue
			}

			data, ok := record[1].(string)
			if !ok {
				fmt.Println("invalid arbitrary record data type")

				continue
			}

			bytes, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				fmt.Println("invalid arbitrary record base64:", err.Error())

				continue
			}

			length := len(bytes)
			if length > math.MaxUint16 {
				fmt.Println("invalid DNS data length:", length)

				continue
			}

			header := dns.RR_Header{
				Name:     name,
				Rrtype:   *typeId,
				Class:    dns.ClassINET,
				Rdlength: uint16(length),
			}

			parsed, _, err := dns.UnpackRRWithHeader(header, bytes, 0)
			if err != nil {
				fmt.Println("invalid arbitrary record:", err.Error())

				continue
			}

			var discard int

			decoded, err := zone.ParseRecord(parsed.String(), false, &discard)
			if err != nil {
				fmt.Println("invalid arbitrary record:", err.Error())

				continue
			}

			if decoded != nil {
				ret = append(ret, *decoded)
			}
		}
	default:
		if !slices.Contains(*unknown, key) {
			*unknown = append(*unknown, key)
		}
	}

	return ret, nil
}

func parseWhoisFields(data map[string]any) *ncasn.WhoisFields {
	var fields ncasn.WhoisFields

	r, ok := data["r"]
	if ok {
		rStr, ok := r.(string)
		if !ok {
			fmt.Println("invalid registrant type")

			return nil
		}

		fields.Registrant = &rStr
	}

	rr, ok := data["rr"]
	if ok {
		rrStr, ok := rr.(string)
		if !ok {
			fmt.Println("invalid registrar type")

			return nil
		}

		fields.Registrar = &rrStr
	}

	a, ok := data["a"]
	if ok {
		aStr, ok := a.(string)
		if !ok {
			fmt.Println("invalid admin type")

			return nil
		}

		fields.AdmContact = &aStr
	}

	t, ok := data["t"]
	if ok {
		tStr, ok := t.(string)
		if !ok {
			fmt.Println("invalid tech type")

			return nil
		}

		fields.TechContact = &tStr
	}

	return &fields
}

func parseWhois(value any) *ncasn.Whois {
	typeOf := reflect.TypeOf(value)
	if typeOf == nil {
		fmt.Println("nil value")

		return nil
	}

	kind := typeOf.Kind()

	var whois *ncasn.Whois

	// default is used
	// nolint: exhaustive
	switch kind {
	case reflect.Map:
		cast, ok := value.(map[string]any)
		if !ok {
			fmt.Println("invalid info field type:", typeOf.String())

			return nil
		}

		fields := parseWhoisFields(cast)

		whois = &ncasn.Whois{Fields: fields}
	case reflect.String:
		// Checked above.
		cast := value.(string) // nolint: forcetypeassert
		whois = &ncasn.Whois{Entity: &cast}
	default:
		fmt.Println("invalid info field type:", typeOf.String())
	}

	return whois
}

type zoneWithCoverage struct {
	Zone    *util.GenericZone
	Total   int
	Skipped int
	Unknown []string
}

func fixNs(index int, record *ncasn.NSIP, obj map[string]any) {
	sub, ok := obj["map"]
	if !ok {
		sub = map[string]any{}
		obj["map"] = sub
	}

	// Exclusively set above.
	cast := sub.(map[string]any) // nolint: forcetypeassert

	indexed := fmt.Sprint("ns", index)

	ns, ok := cast[indexed]
	if !ok {
		ns = map[string]any{}
		cast[indexed] = ns
	}

	// Ibid.
	nsCast := ns.(map[string]any) // nolint: forcetypeassert

	var (
		ipKey string
		ipVal string
	)

	if record.A != nil {
		ipKey = "ip"
		ipVal = net.IP(record.A.Target).To4().String()
	} else {
		ipKey = "ip6"
		ipVal = net.IP(record.AAAA.Bytes).String()
	}

	ip, ok := nsCast[ipKey]
	if !ok {
		ip = []string{}
	}

	ipStr, ok := ip.(string)
	if ok {
		ip = []string{ipStr}
	}

	// Ibid.
	ipCast := ip.([]string) // nolint: forcetypeassert
	ipCast = append(ipCast, ipVal)

	if len(ipCast) == 1 {
		nsCast[ipKey] = ipCast[0]
	} else {
		nsCast[ipKey] = ipCast
	}
}

func jsonToZone(data *Name) (*zoneWithCoverage, error) {
	parser := json.NewDecoder(bytes.NewReader([]byte(data.Value)))
	parser.UseNumber()

	var parsed map[string]any

	err := parser.Decode(&parsed)
	if err != nil {
		return nil, err
	}

	var (
		ret      []util.GenericNameRecord
		zone     util.GenericZone
		coverage zoneWithCoverage
	)

	// Account for nondeterministic map iteration
	keys := make([]string, 0, len(parsed))
	for key := range parsed {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	for _, key := range keys {
		value := parsed[key]
		if key == "info" {
			zone.Info = parseWhois(value)

			continue
		}

		record, err := handleField(key, value, "", &coverage.Skipped, parsed, &coverage.Unknown)
		if err != nil {
			fmt.Printf("Error while parsing %s for %s: %s\n", key, data.Name, err.Error())

			continue
		}

		coverage.Total += len(record)
		ret = append(ret, record...)
	}

	if ret == nil {
		return nil, nil
	}

	zone.Records = handleNs(ret, parsed)
	coverage.Zone = &zone

	return &coverage, nil
}

func handleNs(records []util.GenericNameRecord, parsed map[string]any) []util.GenericNameRecord {
	i := 0

	for _, record := range records {
		if record.RecordData.Ns == nil {
			continue
		}

		if record.RecordData.Ns.Ip == nil {
			continue
		}

		fixNs(i, record.RecordData.Ns.Ip, parsed)

		i++
	}

	return applySuppression(records)
}

func combine(zone *util.GenericZone, json *Name, hidden bool, unknown []string) (*util.Zone, error) {
	slices.SortFunc(zone.Records, util.CmpRecords)

	cborEncoded, err := cbor.RecordsToCbor(zone.Records, hidden)
	if err != nil {
		return nil, err
	}

	torEncoded, err := tor.RecordsToTor(zone.Records, hidden)
	if err != nil {
		return nil, fmt.Errorf("failed to convert blockchain records to Tor format: %s", err.Error())
	}

	return &util.Zone{
		Zone:        zone,
		Json:        json.Value,
		Cbor:        cborEncoded,
		Tor:         torEncoded,
		Base:        strings.TrimPrefix(json.Name, "d/") + ".bit",
		UnknownJson: unknown,
	}, nil
}

func JsonFileToZones(file string, hidden bool) ([]util.Zone, error) {
	// Passing untrusted arguments to a benchmark would be problematic anyway.
	fd, err := os.Open(file) // nolint: gosec
	if err != nil {
		return nil, err
	}

	// Handling Close() failures is surely out of scope?
	defer fd.Close() // nolint: errcheck

	data, err := io.ReadAll(fd)
	if err != nil {
		return nil, err
	}

	var parsed []Name

	err = json.Unmarshal(data, &parsed)
	if err != nil {
		return nil, err
	}

	var ret []util.Zone

	for _, name := range parsed {
		// Impossible JSON
		if !strings.HasPrefix(name.Value, "{") {
			continue
		}

		zone, err := jsonToZone(&name)
		if err != nil {
			fmt.Printf("failed to parse %s = %s: %s\n", name.Name, name.Value, err.Error())

			continue
		}

		if zone != nil {
			merged, err := combine(zone.Zone, &name, hidden, zone.Unknown)
			if err != nil {
				return nil, err
			}

			if zone.Total != 0 {
				merged.Coverage = float64(zone.Total-zone.Skipped) / float64(zone.Total)
			}

			base := strings.TrimPrefix(name.Name, "d/") + ".bit"
			merged.Zone.Records = util.CollapseNsGlues(merged.Zone.Records, base)

			ret = append(ret, *merged)
		}
	}

	return ret, nil
}
