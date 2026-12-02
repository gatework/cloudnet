package cloudnet

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

// EdgeObservationIndex correlates local probe targets with configuration.
// The vantage point is the host running cloudnet, including for an origin probe.
type EdgeObservationIndex struct {
	From    time.Time               `json:"from"`
	Through time.Time               `json:"through"`
	Vantage string                  `json:"vantage"`
	Targets []EdgeObservationTarget `json:"targets"`
}

// EdgeObservationTarget identifies a runtime measurement that may corroborate an edge trace.
type EdgeObservationTarget struct {
	Role    string               `json:"role"`
	Entry   *ResourceRef         `json:"entry,omitempty"`
	Address string               `json:"address"`
	SNI     string               `json:"configured_sni,omitempty"`
	Port    string               `json:"configured_port,omitempty"`
	Probes  []EdgeProbeReference `json:"probes"`
}

// EdgeProbeReference identifies a stored observation relevant to an edge or origin endpoint.
type EdgeProbeReference struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	ObservedAt    time.Time  `json:"observed_at"`
	Match         string     `json:"matched_by"`
	Probe         *TLSProbe  `json:"tls_probe,omitempty"`
	Peer          string     `json:"peer,omitempty"`
	Failure       TLSFailure `json:"failure,omitempty"`
	CanonicalName string     `json:"canonical_name,omitempty"`
}

// EdgeObservations returns up to five DNS and five TLS measurements per endpoint
// in the seven days ending at through. Every match is an index into local observations.
func (s *Store) EdgeObservations(ctx context.Context, trace EdgeTrace, through time.Time) (EdgeObservationIndex, error) {
	out := EdgeObservationIndex{Through: through.UTC(), From: through.UTC().Add(-7 * 24 * time.Hour), Vantage: "local_probe"}
	seen := map[[4]string]bool{}
	add := func(target EdgeObservationTarget) error {
		if target.Address == "" {
			return nil
		}
		key := [4]string{target.Address, target.SNI, target.Port, ""}
		if target.Entry != nil {
			key[3] = target.Entry.Key()
		}
		if seen[key] {
			return nil
		}
		seen[key] = true
		target.Probes = []EdgeProbeReference{}
		for _, kind := range []string{"tls", "dns"} {
			rows, err := s.edgeMeasurements(ctx, target, kind, out.From, out.Through)
			if err != nil {
				return err
			}
			target.Probes = append(target.Probes, rows...)
		}
		out.Targets = append(out.Targets, target)
		return nil
	}
	if err := add(EdgeObservationTarget{Role: "requested_domain", Address: canonHostname(trace.Hostname)}); err != nil {
		return out, err
	}
	for _, entry := range trace.Entries {
		for _, origin := range entry.Origins {
			target := EdgeObservationTarget{Role: "configured_origin", Entry: &entry.Ref, Address: canonHostname(origin.Address), SNI: canonHostname(origin.SNI), Port: origin.Port}
			if err := add(target); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

func (s *Store) edgeMeasurements(ctx context.Context, t EdgeObservationTarget, kind string, from, until time.Time) ([]EdgeProbeReference, error) {
	query := `SELECT id,data FROM runtime_observations WHERE kind=? AND observed_at BETWEEN ? AND ?`
	args := []any{kind, from.UnixNano(), until.UnixNano()}
	if kind == "dns" {
		query += " AND target=?"
		args = append(args, t.Address)
	} else {
		// Filter before LIMIT, so frequent probes on a different port or SNI
		// cannot eclipse an earlier observation of the configured origin.
		query += " AND (lower(rtrim(json_extract(data,'$.tls.probe.address'),'.'))=?"
		args = append(args, t.Address)
		if t.Role == "requested_domain" {
			query += " OR target=?"
			args = append(args, t.Address)
		} else if ip, err := netip.ParseAddr(t.Address); err == nil {
			// Match the connected peer as well when an origin is configured by IP.
			host := ip.String()
			if ip.Is6() {
				host = "[" + host + "]"
			}
			query += " OR substr(json_extract(data,'$.tls.result.peer'),1,?)=?"
			args = append(args, len(host)+1, host+":")
		}
		query += ")"
		if t.SNI != "" {
			query += " AND target=?"
			args = append(args, t.SNI)
		}
		if t.Port != "" {
			port, err := strconv.Atoi(t.Port)
			if err != nil || port < 1 || port > 65535 {
				return nil, nil
			}
			query += " AND json_extract(data,'$.tls.probe.port')=?"
			args = append(args, port)
		}
	}
	query += " ORDER BY observed_at DESC,id LIMIT 5"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []EdgeProbeReference
	for rows.Next() {
		var row EdgeProbeReference
		var data []byte
		if err := rows.Scan(&row.ID, &data); err != nil {
			return nil, err
		}
		var o RuntimeObservation
		if err := decodeDocument(data, &o); err != nil {
			return nil, err
		}
		row.Kind, row.Status, row.ObservedAt = o.Kind, o.Status, o.ObservedAt
		switch {
		case o.TLS != nil:
			row.Probe, row.Peer, row.Failure = &o.TLS.Probe, o.TLS.Result.Peer, o.TLS.Result.Failure
			switch {
			case canonHostname(row.Probe.Address) == t.Address:
				row.Match = "probe_address"
			case t.Role == "requested_domain":
				row.Match = "sni_only"
			default:
				row.Match = "peer_address"
			}
		case o.DNS != nil:
			row.Match, row.CanonicalName = "queried_name", o.DNS.CanonicalName
		default:
			return nil, fmt.Errorf("observation %s lacks %s evidence", row.ID, kind)
		}
		result = append(result, row)
	}
	return result, rows.Err()
}
