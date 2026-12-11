package entity

import "time"

// Displaced is an inference result an operator overrode (2.0 E7): what
// Tessera would show for one attribute of a host had the operator not set it
// by hand.
//
// It is derived on every rebuild, like the rest of the entity layer. The
// operator's value and every observation that could have won are in the log,
// so replaying the log recovers the displaced verdict; nothing about it has
// to be kept outside the log to survive a rebuild. It is recomputed with the
// rules of the running build, which is what a rule ranking needs: a rule
// fixed since the override no longer counts against itself.
//
// A row exists only while the two disagree. When Tessera comes to the
// operator's answer on its own, nothing is displaced and the row goes.
type Displaced struct {
	HostID    int64  `json:"host_id"`
	StableID  string `json:"stable_id"`
	Attribute string `json:"attribute"` // device_class | os_guess | model | hostname

	// The operator's value and when it was set.
	Manual   string    `json:"manual"`
	ManualAt time.Time `json:"manual_at"`

	// What Tessera would have concluded: the value, the source that would
	// have won, its effective confidence, and, when the inference layer
	// decided it, the rules that voted for it.
	Value      string   `json:"value"`
	Source     string   `json:"source"`
	Confidence int      `json:"confidence"`
	Rules      []string `json:"rules,omitempty"`
}
