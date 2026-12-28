package account

// CountPasswordChecks makes every password check add to *n until the
// returned function puts bcrypt's check back.
func CountPasswordChecks(n *int) func() {
	prev := comparePassword
	comparePassword = func(hash, pw []byte) error {
		*n++
		return prev(hash, pw)
	}
	return func() { comparePassword = prev }
}

var NameKey = nameKey
