module github.com/AGI-Gateway/XCP/core/fastpath

go 1.27

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.3.0
	github.com/quic-go/quic-go v0.67.0
	golang.org/x/text v0.44.0
)

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

// golang.org does not serve git; github.com/golang does, and is the same source.
// text stays at 0.21, whose Unicode tables (15) are those of the Python gateway. Newer ones
// would have the two firewalls read some characters differently.
replace (
	golang.org/x/crypto => github.com/golang/crypto v0.60.0
	golang.org/x/net => github.com/golang/net v0.64.0
	golang.org/x/sys => github.com/golang/sys v0.50.0
	golang.org/x/text => github.com/golang/text v0.21.0
)
