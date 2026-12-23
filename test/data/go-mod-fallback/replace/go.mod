module example.com/r

go 1.23

require (
	example.com/local v0.0.0
	github.com/BurntSushi/toml v1.3.2
	github.com/google/uuid v1.3.0
	github.com/spf13/pflag v1.0.5
	github.com/pkg/errors v0.9.0 // indirect; kept for a plugin
)

// Nothing requires github.com/kr/pretty, so this has no effect.
replace github.com/kr/pretty => github.com/kr/pretty v0.3.1

// uuid is required at v1.3.0, so this has no effect either.
replace github.com/google/uuid v1.0.0 => github.com/google/uuid v1.6.0

replace github.com/spf13/pflag => github.com/spf13/pflag v1.0.9

// The directive for the required version wins over the one for every version.
replace github.com/pkg/errors => github.com/pkg/errors v0.8.0
replace github.com/pkg/errors v0.9.0 => github.com/pkg/errors v0.9.1

replace example.com/local => ./local
