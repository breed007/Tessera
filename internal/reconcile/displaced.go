package reconcile

import (
	"strings"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// displacedAttrs are the inferred attributes an operator corrects by hand,
// in the order a host's displaced verdicts are listed (2.0 E7). A display
// name is not among them: it labels a device and says nothing about whether
// Tessera identified it correctly. A hand-set hostname does, because the
// hostname is what the naming rules produce.
var displacedAttrs = []observation.Attribute{
	observation.AttrDeviceClass,
	observation.AttrOSGuess,
	observation.AttrModel,
	observation.AttrHostname,
}

// displaced returns the verdicts the operator's hand-set values displaced on
// one host: for each attribute a manual value wins, what Tessera would show
// without it. The answer is worked out exactly as snapshot works out the
// shown value, minus the manual candidates: the source-precedence setting,
// then the model specificity guard, then, for the class and OS only, the
// inference layer when no collector said anything. res is that host's
// inference result (empty on a decoy, where inference does not run).
//
// Nothing is returned for an attribute where Tessera, left alone, agrees with
// the operator, or has no answer at all: an operator filling a gap has
// corrected nothing.
func (e *engine) displaced(h *hostAcc, hostID int64, res inferResult) []entity.Displaced {
	var out []entity.Displaced
	for _, attr := range displacedAttrs {
		r := h.attrs[attr]
		w, ok := winnerScored(r)
		if !ok || w.obs.Source != observation.SourceManual {
			continue
		}
		d := entity.Displaced{
			HostID:    hostID,
			StableID:  h.stableID,
			Attribute: string(attr),
			Manual:    w.obs.Value,
			ManualAt:  w.obs.ObservedAt,
		}
		discovered := &resolver{}
		for _, c := range r.cands {
			if c.obs.Source != observation.SourceManual {
				discovered.add(c)
			}
		}
		if alt, ok := winnerScoredPref(discovered, e.precedence[string(attr)]); ok {
			if attr == observation.AttrModel {
				alt = discovered.mostSpecific(alt)
			}
			d.Value = alt.obs.Value
			d.Source = string(alt.obs.Source)
			conf := alt.eff
			if attr == observation.AttrDeviceClass || attr == observation.AttrOSGuess {
				conf *= e.randomizedFactor(h)
			}
			d.Confidence = clampConf(conf)
			if splitVerdict(discovered, alt, attr, d.Manual) {
				continue
			}
		} else {
			switch attr {
			case observation.AttrDeviceClass:
				d.Value, d.Confidence, d.Rules = res.deviceClass, res.deviceConf, res.deviceRules
			case observation.AttrOSGuess:
				d.Value, d.Confidence, d.Rules = res.osGuess, res.osConf, res.osRules
			}
			if d.Value != "" {
				d.Source = string(observation.SourceInferred)
			}
		}
		if d.Value == "" || sameVerdict(attr, d.Value, d.Manual) {
			continue
		}
		out = append(out, d)
	}
	return out
}

// tieMargin is how much stronger, in effective confidence, the displaced
// value must be than the same source's support for the operator's value.
const tieMargin = 1.0

// splitVerdict reports whether the source behind alt also reported the
// operator's value just as strongly. One mDNS sweep can carry both a
// device's old and new answer at equal confidence; which one wins then turns
// on sub-second order, so every sweep would add or remove the disagreement.
// A source that says both has not contradicted the operator, so nothing is
// counted as displaced.
func splitVerdict(r *resolver, alt scored, attr observation.Attribute, manual string) bool {
	for _, c := range r.cands {
		if c.obs.Source == alt.obs.Source && c.tier == alt.tier &&
			sameVerdict(attr, c.obs.Value, manual) && alt.eff-c.eff < tieMargin {
			return true
		}
	}
	return false
}

// sameVerdict reports whether Tessera's answer and the operator's say the
// same thing. Device classes are already normalized on the way into the
// accumulator; the free-text attributes are compared without regard to case
// or surrounding space, so an operator who only changed the capitalization
// is not counted as overruling a rule.
func sameVerdict(attr observation.Attribute, a, b string) bool {
	if attr == observation.AttrDeviceClass {
		return a == b
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}
