package proxy

import "encoding/json"

// get_pac_* answers {"pac":[]} for an unknown UUID. Decoding that [] as the
// zero value lets api.Get report ErrNotFound instead of a type error.

func (p *PacProxy) UnmarshalJSON(b []byte) error {
	type plain PacProxy
	return unmarshalPac(b, (*plain)(p))
}

func (p *PacMatch) UnmarshalJSON(b []byte) error {
	type plain PacMatch
	return unmarshalPac(b, (*plain)(p))
}

func (p *PacRule) UnmarshalJSON(b []byte) error {
	type plain PacRule
	return unmarshalPac(b, (*plain)(p))
}

func unmarshalPac(b []byte, v any) error {
	if string(b) == "[]" {
		return nil
	}
	return json.Unmarshal(b, v)
}
