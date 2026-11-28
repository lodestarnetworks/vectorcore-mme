// Modified for the Lodestar Networks distribution of VectorCore MME.

package buildinfo

// Version is overridden at build time from the Makefile via -ldflags.
var Version = "dev"

// The S11 drain attestation pins are deliberately build-time values rather
// than runtime configuration. A production MME which requires an offline
// drain therefore cannot be started with a different proof path, SGW peer, or
// inventory endpoint merely by changing mme.yaml. Development builds leave
// S11DrainAttestationPath empty and do not require a proof.
var (
	S11DrainAttestationPath     = ""
	S11DrainExpectedBindAddress = ""
	// Multi-peer builds pin the complete static manifest; single-peer pins remain unchanged.
	S11DrainExpectedManifestPath    = ""
	S11DrainExpectedManifestSHA256  = ""
	S11DrainExpectedPeerAddress     = ""
	S11DrainExpectedInventoryURL    = ""
	S11DrainExpectedSGWTopologyID   = ""
	S11DrainExpectedSGWConfigPath   = ""
	S11DrainExpectedSGWConfigSHA256 = ""
	S11DrainBootIDPath              = "/proc/sys/kernel/random/boot_id"
	S11DrainProofMaxAge             = "2m"
)
