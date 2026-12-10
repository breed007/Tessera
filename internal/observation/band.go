package observation

// ConfidentBand is the lowest confidence at which Tessera treats a verdict as
// confident: the interface shows it as high (confLevel in app.js), and it is
// the band where a verdict wins against ordinary first-party data. A rule
// that reaches it must rest on something a device said about itself (a
// banner, a title, a certificate, a protocol answer), never on an open port
// alone. Ports are evidence, not identity: a honeypot opens ports precisely
// to look like the services behind them (2.0 E3).
const ConfidentBand = 70

// PortOnlyCap is the highest confidence a verdict resting only on an open
// port may carry. It sits clearly below ConfidentBand so decay and rounding
// cannot lift it into it.
const PortOnlyCap = 65
