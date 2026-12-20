module vtmlabs.local/evachannel

go 1.24.7

require github.com/umbra-novus-labs/eva-galaxy v0.0.0

// FK-1 v0.3 maintenance-B is consumed read-only. Place (or link) the unchanged
// source tree next to this module as ../maintenance-B.
replace github.com/umbra-novus-labs/eva-galaxy => ../maintenance-B
