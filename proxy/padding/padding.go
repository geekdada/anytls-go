package padding

import (
	"anytls/util"
	"crypto/md5"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"

	"github.com/sagernet/sing/common/atomic"
)

const CheckMark = -1

var defaultPaddingScheme = []byte(`stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`)

type paddingRule struct {
	min       int
	span      int // max - min; 0 means fixed value min
	checkMark bool
}

type PaddingFactory struct {
	scheme    util.StringMap
	rules     [][]paddingRule // pre-parsed rules indexed by pkt (0..Stop-1)
	RawScheme []byte
	Stop      uint32
	Md5       string
}

var DefaultPaddingFactory atomic.TypedValue[*PaddingFactory]

func init() {
	UpdatePaddingScheme(defaultPaddingScheme)
}

func UpdatePaddingScheme(rawScheme []byte) bool {
	if p := NewPaddingFactory(rawScheme); p != nil {
		DefaultPaddingFactory.Store(p)
		return true
	}
	return false
}

func NewPaddingFactory(rawScheme []byte) *PaddingFactory {
	p := &PaddingFactory{
		RawScheme: rawScheme,
		Md5:       fmt.Sprintf("%x", md5.Sum(rawScheme)),
	}
	scheme := util.StringMapFromBytes(rawScheme)
	if len(scheme) == 0 {
		return nil
	}
	if stop, err := strconv.Atoi(scheme["stop"]); err == nil && stop >= 0 {
		p.Stop = uint32(stop)
	} else {
		return nil
	}
	p.scheme = scheme
	if p.Stop > 0 {
		p.rules = make([][]paddingRule, p.Stop)
		for pkt := uint32(0); pkt < p.Stop; pkt++ {
			s, ok := scheme[strconv.Itoa(int(pkt))]
			if !ok {
				continue
			}
			var pktRules []paddingRule
			for sRange := range strings.SplitSeq(s, ",") {
				if sRange == "c" {
					pktRules = append(pktRules, paddingRule{checkMark: true})
					continue
				}
				loStr, hiStr, ok := strings.Cut(sRange, "-")
				if !ok || strings.Contains(hiStr, "-") {
					continue
				}
				lo, err := strconv.ParseInt(loStr, 10, 64)
				if err != nil {
					continue
				}
				hi, err := strconv.ParseInt(hiStr, 10, 64)
				if err != nil {
					continue
				}
				if lo > hi {
					lo, hi = hi, lo
				}
				if lo <= 0 || hi <= 0 {
					continue
				}
				pktRules = append(pktRules, paddingRule{
					min:  int(lo),
					span: int(hi - lo),
				})
			}
			p.rules[pkt] = pktRules
		}
	}
	return p
}

// AppendRecordPayloadSizes appends the generated record payload sizes for pkt
// onto dst, allowing callers to reuse a stack or scratch slice with zero allocations.
func (p *PaddingFactory) AppendRecordPayloadSizes(dst []int, pkt uint32) []int {
	if pkt >= uint32(len(p.rules)) {
		return dst
	}
	rules := p.rules[pkt]
	for _, r := range rules {
		if r.checkMark {
			dst = append(dst, CheckMark)
		} else if r.span == 0 {
			dst = append(dst, r.min)
		} else {
			dst = append(dst, r.min+rand.IntN(r.span))
		}
	}
	return dst
}

func (p *PaddingFactory) GenerateRecordPayloadSizes(pkt uint32) []int {
	if pkt >= uint32(len(p.rules)) {
		return nil
	}
	rules := p.rules[pkt]
	if len(rules) == 0 {
		return nil
	}
	pktSizes := make([]int, len(rules))
	for i, r := range rules {
		if r.checkMark {
			pktSizes[i] = CheckMark
		} else if r.span == 0 {
			pktSizes[i] = r.min
		} else {
			pktSizes[i] = r.min + rand.IntN(r.span)
		}
	}
	return pktSizes
}
