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

package ncasn

import (
	"strings"
)

type A struct {
	Target []byte `asn1:"size:4"`
}

type AAAA struct {
	// ZeroOffset should be ignored, it is used internally but must be exported for go-asn to handle it.
	ZeroOffset *uint8 `asn1:"optional,size:0..13"`
	Bytes      []byte `asn1:"size:0..16"`
}

type SRVService uint8

const (
	Dccp SRVService = iota
	Http
	Ipv6
	Ldap
	Ocsp
	Sctp
	Sip
	Stun
	Turn
	Xmpp
	SipFederationTls
	XmppClient
	XmppServer
)

type SRVProto uint8

const (
	Tcp SRVProto = iota
	Udp
	Tls
)

type SRVMeta struct {
	Service SRVService `asn1:"size:0..12"`
	Proto   SRVProto   `asn1:"size:0..2"`
}

var SrvLabelToService = map[string]SRVService{
	"_dccp":             Dccp,
	"_http":             Http,
	"_ipv6":             Ldap,
	"_ocsp":             Ocsp,
	"_sctp":             Sctp,
	"_sip":              Sip,
	"_stun":             Stun,
	"_stuns":            Stun,
	"_turn":             Turn,
	"_turns":            Turn,
	"_xmpp":             Xmpp,
	"_sipfederationtls": SipFederationTls,
	"_xmpp-client":      XmppClient,
	"_xmpp-server":      XmppServer,
}

var SrvLabelToProto = map[string]SRVProto{
	"_tcp": Tcp,
	"_udp": Udp,
	"_tls": Tls,
}

func SrvNameToMeta(name string) *SRVMeta {
	labels := strings.Split(name, ".")

	srvLabelCount := 2
	if len(labels) < srvLabelCount {
		return nil
	}

	service, found := SrvLabelToService[labels[0]]
	if !found {
		return nil
	}

	proto, found := SrvLabelToProto[labels[1]]

	if !found {
		return nil
	}

	return &SRVMeta{Service: service, Proto: proto}
}

func (meta SRVMeta) ToPrefix() string {
	var service string

	for k, v := range SrvLabelToService {
		if v == meta.Service {
			service = k

			break
		}
	}

	var proto string

	for k, v := range SrvLabelToProto {
		if v == meta.Proto {
			proto = k

			break
		}
	}

	return service + "." + proto
}

type SRV struct {
	Meta *SRVMeta `asn1:"optional"`
	Data SRVData
}

type SRVData struct {
	Priority uint16  `asn1:"size:0..65535"`
	Weight   *uint16 `asn1:"optional,size:0..65535"`
	Port     uint16  `asn1:"size:0..65535"`
	Target   string  `asn1:"dnsname,size:0..255"`
}

type DS struct {
	KeyTag uint16 `asn1:"size:0..65535"`
	// Use GetKeyAlgorithm().
	AlgorithmIndex uint8 `asn1:"size:0..3"`
	Digest         DsDigestUnion
}

type TXT struct {
	// Whether the record's domain should be prefixed by _token._dnswl.
	DnsWl bool
	// May contain quoted strings up to 255 characters each.
	Content string `asn1:"ia5string,size:0..4096"`
}

// TLSA records are always assumed to be DANE-TA.
type TLSA struct {
	// 2 = https://datatracker.ietf.org/doc/html/draft-ietf-cose-cbor-encoded-cert-21, see https://www.iana.org/assignments/dane-parameters#selectors
	Selector        uint8 `asn1:"size:0..2"`
	AssociationData TlsaUnion
}

// LOC Lat and Long are expressed as milliarcseconds, this matches the DNS wire format and should be more efficient than
// encoding degrees/minutes/seconds individually when seconds are included.
type LOC struct {
	Lat  uint32 `asn1:"size:0..4294967295"`
	Long uint32 `asn1:"size:0..4294967295"`

	// Centimeters, 0 refers to -100000m.
	Altitude uint32 `asn1:"size:0..4294967295"`

	Size *LOCExponent `asn1:"optional"`
	// Must be nil if Size is nil
	HorizontalPrecision *LOCExponent `asn1:"optional"`
	// Must be nil if HorizontalPrecision is nil
	VerticalPrecision *LOCExponent `asn1:"optional"`
}

type MX struct {
	Priority uint16 `asn1:"size:0..65535"`
	Target   string `asn1:"dnsname,size:0..255"`
}

type SSHFP struct {
	KeyAlgoIndex uint8 `asn1:"size:0..2"`
	// Assumed to be SHA-256.
	Fingerprint []byte `asn1:"size:32"`
}

func (record *SSHFP) GetKeyAlgo() uint8 {
	var offset uint8 = 4

	return record.KeyAlgoIndex + offset
}

type OnionV3 struct {
	// The version byte is omitted as upgrading may require a schema change anyway, append 0x03 before base32 encoding. The checksum bytes are also omitted.
	Bytes []byte `asn1:"size:32"`
}

type I2PB32 struct {
	Bytes []byte `asn1:"size:32"`
}

// I2PEB32 stores an I2P address following https://i2p.net/en/docs/overview/naming/#extended-base32-names.
type I2PEB32 struct {
	PublicSigType  uint8 `asn1:"size:0..31"` // "Don't expect 2-byte sigtypes to ever happen, we're only up to 13. No need to implement now."
	BlindedSigType uint8 `asn1:"size:0..31"`
	Secret         bool
	ClientAuth     bool
	Key            []byte `asn1:"size:32"` // More may be required for some SigTypes?
}

type HyphanetUSK struct {
	KeyHash []byte `asn1:"size:32"`
	Key     []byte `asn1:"size:32"`
	Extra   []byte `asn1:"size:5"`
	Name    string `asn1:"utf8string,size:1..512"`
	// Not quite the entire int64 range, to prevent the mixed radix base from overflowing uint64
	Edition int64 `asn1:"size:-9223372036854775807..9223372036854775807"`
}

type IPNS struct {
	// Assumed to be Ed25519.
	Key []byte `asn1:"size:32"`
}

type Generic struct {
	Type   uint16 `asn1:"size:0..65535"`
	Target string `asn1:"ia5string,size:0..255"`
}

type Import struct {
	Name      string  `asn1:"chainname,size:3..63"`
	Subdomain *string `asn1:"optional,dnsmatcher,size:0..249"`
}

type NSIP struct {
	A    *A    `asn1:"choice:0"`
	AAAA *AAAA `asn1:"choice:1"`
}

type NS struct {
	String *string `asn1:"choice:0,dnsname,size:0..255"`
	Ip     *NSIP   `asn1:"choice:1"`
}
