package dnsroute

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/oschwald/maxminddb-golang"
	"google.golang.org/protobuf/encoding/protowire"
)

// The domain types of the v2ray GeoSite format.
const (
	geoDomainPlain  = 0
	geoDomainRegex  = 1
	geoDomainDomain = 2
	geoDomainFull   = 3
)

// geoDomain is a domain entry of a GeoSite list.
type geoDomain struct {
	value string
	attrs []string
	typ   uint64
}

// geoSiteDB is a GeoSite.dat file in the v2ray format.  The lists are decoded
// lazily, since the file is large and only a few lists are usually used.
type geoSiteDB struct {
	// lists maps the lowercased list codes to their encoded entries.
	lists map[string][]byte
}

// openGeoSite reads the GeoSite.dat file at path.
func openGeoSite(path string) (db *geoSiteDB, err error) {
	// #nosec G304 -- Trust the path explicitly given by the user.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	db = &geoSiteDB{lists: map[string][]byte{}}
	err = forEachEntry(data, func(entry []byte) (err error) {
		code, err := geoEntryCode(entry)
		if err != nil {
			return err
		}

		db.lists[strings.ToLower(code)] = entry

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decoding geosite: %w", err)
	}

	return db, nil
}

// items returns the rule items for the GeoSite code in the mihomo format:
// list[@attr]..., optionally prefixed with ! to negate the match.
func (db *geoSiteDB) items(code string) (items []item, err error) {
	negate, name, attrs := parseGeoSiteCode(code)
	if name == "" {
		return nil, fmt.Errorf("geosite %q: empty list name", code)
	}

	entry, ok := db.lists[name]
	if !ok {
		return nil, fmt.Errorf("geosite list %q not found", name)
	}

	domains, err := decodeGeoSite(entry)
	if err != nil {
		return nil, fmt.Errorf("geosite list %q: %w", name, err)
	}

	items, err = geoSiteItems(domains, attrs)
	if err != nil {
		return nil, fmt.Errorf("geosite %q: %w", code, err)
	} else if len(items) == 0 {
		// Make sure that an empty list doesn't make the rule match
		// everything.
		items = []item{neverItem{}}
	}

	if negate {
		return []item{notItem(items)}, nil
	}

	return items, nil
}

// parseGeoSiteCode parses the GeoSite code in the mihomo format.
func parseGeoSiteCode(code string) (negate bool, name string, attrs []string) {
	negate = strings.HasPrefix(code, "!")
	code = strings.ToLower(strings.TrimPrefix(code, "!"))

	parts := strings.Split(code, "@")
	for _, a := range parts[1:] {
		if a = strings.TrimSpace(a); a != "" {
			attrs = append(attrs, a)
		}
	}

	return negate, strings.TrimSpace(parts[0]), attrs
}

// geoSiteItems returns the rule items for the domains with all attrs.
func geoSiteItems(domains []geoDomain, attrs []string) (items []item, err error) {
	var full, suffixes, keywords, regexes []string
	for _, d := range domains {
		if !hasAllAttrs(d.attrs, attrs) {
			continue
		}

		switch d.typ {
		case geoDomainPlain:
			keywords = append(keywords, d.value)
		case geoDomainRegex:
			regexes = append(regexes, d.value)
		case geoDomainDomain:
			suffixes = append(suffixes, d.value)
		case geoDomainFull:
			full = append(full, d.value)
		}
	}

	return newDomainItems(full, suffixes, keywords, regexes)
}

// hasAllAttrs returns true if have contains all of want, ignoring the case.
func hasAllAttrs(have, want []string) (ok bool) {
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h string) (eq bool) { return strings.EqualFold(h, w) }) {
			return false
		}
	}

	return true
}

// notItem matches if none of its items match.
type notItem []item

// matchItem implements the [item] interface for notItem.
func (n notItem) matchItem(m *Metadata) (ok bool) {
	return !matchAny(n, m)
}

// forEachEntry calls f for each entry, field 1, of a GeoSiteList or GeoIPList
// message.
func forEachEntry(data []byte, f func(entry []byte) (err error)) (err error) {
	return forEachField(data, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		if num != 1 || typ != protowire.BytesType {
			return nil
		}

		return f(val)
	})
}

// geoEntryCode returns the country_code, field 1, of a GeoSite or GeoIP
// message.
func geoEntryCode(entry []byte) (code string, err error) {
	err = forEachField(entry, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		if num == 1 && typ == protowire.BytesType {
			code = string(val)
		}

		return nil
	})

	return code, err
}

// decodeGeoSite decodes the domains, field 2, of a GeoSite message.
func decodeGeoSite(entry []byte) (domains []geoDomain, err error) {
	err = forEachField(entry, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		if num != 2 || typ != protowire.BytesType {
			return nil
		}

		d, err := decodeGeoDomain(val)
		if err != nil {
			return err
		}

		domains = append(domains, d)

		return nil
	})

	return domains, err
}

// decodeGeoDomain decodes a Domain message: type, field 1, value, field 2, and
// attribute, field 3.
func decodeGeoDomain(data []byte) (d geoDomain, err error) {
	err = forEachField(data, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		switch {
		case num == 1 && typ == protowire.VarintType:
			d.typ, _ = protowire.ConsumeVarint(val)
		case num == 2 && typ == protowire.BytesType:
			d.value = string(val)
		case num == 3 && typ == protowire.BytesType:
			var key string
			key, err = geoEntryCode(val)
			d.attrs = append(d.attrs, key)
		}

		return err
	})

	return d, err
}

// forEachField calls f for each field of the protobuf message in data.  For
// the varint fields val is the encoded varint, and for the bytes fields it's
// the content.
func forEachField(
	data []byte,
	f func(num protowire.Number, typ protowire.Type, val []byte) (err error),
) (err error) {
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}

		data = data[n:]

		var val []byte
		switch typ {
		case protowire.BytesType:
			val, n = protowire.ConsumeBytes(data)
		case protowire.VarintType:
			_, n = protowire.ConsumeVarint(data)
			if n >= 0 {
				val = data[:n]
			}
		default:
			n = protowire.ConsumeFieldValue(num, typ, data)
		}

		if n < 0 {
			return protowire.ParseError(n)
		}

		data = data[n:]

		err = f(num, typ, val)
		if err != nil {
			return err
		}
	}

	return nil
}

// geoIPDB looks up the country codes of IP addresses.
type geoIPDB interface {
	// items returns the rule item matching the client addresses in the
	// country with the code.
	items(code string) (it item, err error)

	// close releases the resources of the database.
	close() (err error)
}

// openGeoIP opens a GeoIP.dat file in the v2ray format or an MMDB file.
func openGeoIP(path string) (db geoIPDB, err error) {
	// #nosec G304 -- Trust the path explicitly given by the user.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if mr, mmdbErr := maxminddb.FromBytes(data); mmdbErr == nil {
		return newMMDBGeoIP(mr), nil
	}

	return newDatGeoIP(data)
}

// datGeoIP is a GeoIP.dat file in the v2ray format.
type datGeoIP struct {
	// lists maps the lowercased country codes to their encoded entries.
	lists map[string][]byte
}

// newDatGeoIP indexes the GeoIP.dat data.
func newDatGeoIP(data []byte) (db *datGeoIP, err error) {
	db = &datGeoIP{lists: map[string][]byte{}}
	err = forEachEntry(data, func(entry []byte) (err error) {
		code, err := geoEntryCode(entry)
		if err != nil {
			return err
		}

		db.lists[strings.ToLower(code)] = entry

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decoding geoip: %w", err)
	} else if len(db.lists) == 0 {
		return nil, errors.Error("not a geoip.dat or mmdb file")
	}

	return db, nil
}

// items implements the [geoIPDB] interface for *datGeoIP.
func (db *datGeoIP) items(code string) (it item, err error) {
	negate := strings.HasPrefix(code, "!")
	code = strings.ToLower(strings.TrimPrefix(code, "!"))

	entry, ok := db.lists[code]
	if !ok {
		return nil, fmt.Errorf("geoip list %q not found", code)
	}

	var ranges []ipRange
	var reverse bool
	err = forEachField(entry, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		switch {
		case num == 2 && typ == protowire.BytesType:
			var p netip.Prefix
			p, err = decodeGeoCIDR(val)
			ranges = append(ranges, prefixRange(p))
		case num == 3 && typ == protowire.VarintType:
			v, _ := protowire.ConsumeVarint(val)
			reverse = v != 0
		}

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("geoip list %q: %w", code, err)
	}

	it = (*sourceIPItem)(newIPSet(ranges))
	if reverse != negate {
		it = notItem{it}
	}

	return it, nil
}

// decodeGeoCIDR decodes a CIDR message: ip, field 1, and prefix, field 2.
func decodeGeoCIDR(data []byte) (p netip.Prefix, err error) {
	var ip []byte
	var bits uint64
	err = forEachField(data, func(num protowire.Number, typ protowire.Type, val []byte) (err error) {
		switch {
		case num == 1 && typ == protowire.BytesType:
			ip = val
		case num == 2 && typ == protowire.VarintType:
			bits, _ = protowire.ConsumeVarint(val)
		}

		return nil
	})
	if err != nil {
		return netip.Prefix{}, err
	}

	addr, ok := netip.AddrFromSlice(ip)
	if !ok || bits > uint64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("bad cidr %v/%d", ip, bits)
	}

	return netip.PrefixFrom(addr, int(bits)), nil
}

// close implements the [geoIPDB] interface for *datGeoIP.
func (db *datGeoIP) close() (err error) { return nil }

// The types of the MMDB GeoIP databases, the same as in mihomo.
const (
	mmdbTypeMaxMind = iota
	mmdbTypeSing
	mmdbTypeMeta
)

// mmdbGeoIP is an MMDB GeoIP database: MaxMind GeoIP2/GeoLite2 Country,
// sing-geoip, or Meta-geoip0.
type mmdbGeoIP struct {
	reader *maxminddb.Reader
	typ    int
}

// newMMDBGeoIP returns a GeoIP database for the MMDB reader.
func newMMDBGeoIP(r *maxminddb.Reader) (db *mmdbGeoIP) {
	db = &mmdbGeoIP{reader: r}
	switch t := r.Metadata.DatabaseType; t {
	case "sing-geoip":
		db.typ = mmdbTypeSing
	case "Meta-geoip0":
		db.typ = mmdbTypeMeta
	default:
		db.typ = mmdbTypeMaxMind
	}

	return db
}

// lookup returns the lowercased country codes of ip.
func (db *mmdbGeoIP) lookup(ip netip.Addr) (codes []string) {
	switch db.typ {
	case mmdbTypeSing:
		var code string
		_ = db.reader.Lookup(ip.AsSlice(), &code)
		if code != "" {
			codes = append(codes, strings.ToLower(code))
		}
	case mmdbTypeMeta:
		var record any
		_ = db.reader.Lookup(ip.AsSlice(), &record)
		switch record := record.(type) {
		case string:
			codes = append(codes, strings.ToLower(record))
		case []any:
			for _, c := range record {
				if s, ok := c.(string); ok {
					codes = append(codes, strings.ToLower(s))
				}
			}
		}
	default:
		var country struct {
			Country struct {
				IsoCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		_ = db.reader.Lookup(ip.AsSlice(), &country)
		if c := country.Country.IsoCode; c != "" {
			codes = append(codes, strings.ToLower(c))
		}
	}

	return codes
}

// items implements the [geoIPDB] interface for *mmdbGeoIP.
func (db *mmdbGeoIP) items(code string) (it item, err error) {
	negate := strings.HasPrefix(code, "!")
	code = strings.ToLower(strings.TrimPrefix(code, "!"))
	if code == "" {
		return nil, errors.Error("empty geoip code")
	}

	it = &mmdbItem{db: db, code: code}
	if negate {
		it = notItem{it}
	}

	return it, nil
}

// close implements the [geoIPDB] interface for *mmdbGeoIP.
func (db *mmdbGeoIP) close() (err error) {
	return db.reader.Close()
}

// mmdbItem matches the client addresses in a country of an MMDB database.
type mmdbItem struct {
	db   *mmdbGeoIP
	code string
}

// matchItem implements the [item] interface for *mmdbItem.
func (i *mmdbItem) matchItem(m *Metadata) (ok bool) {
	if !m.ClientIP.IsValid() {
		return false
	}

	return slices.Contains(i.db.lookup(m.ClientIP), i.code)
}
