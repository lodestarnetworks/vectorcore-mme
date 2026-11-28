// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/vectorcore/mme/internal/s11drainproof"
)

const nativeDrainPath = "/s11-drain/v1/sessions"

// Only a build-pinned manifest can choose this native inventory contract.
// Ordinary SGWs retain their original schema, validation and drain procedure.
func getPeerInventory(ctx context.Context, peer s11drainproof.StaticPeer, mmeBind string, timeout time.Duration) (sessionInventory, error) {
	addr, err := url.ParseRequestURI(peer.InventoryURL)
	if err != nil {
		return sessionInventory{}, err
	}
	if addr.Path != nativeDrainPath {
		return getStaticInventory(ctx, peer.InventoryURL, timeout)
	}
	raw, err := fetchInventoryBody(ctx, peer.InventoryURL, timeout)
	if err != nil {
		return sessionInventory{}, err
	}
	return decodeNativeInventory(raw, peer.PeerAddress, mmeBind)
}

func decodeNativeInventory(body []byte, peer, mmeBind string) (sessionInventory, error) {
	var v struct {
		Schema   string `json:"schema"`
		SGW      string `json:"sgw"`
		MME      string `json:"mme"`
		Total    *int   `json:"total"`
		Sessions []struct {
			ID      uint64 `json:"id"`
			Key     string `json:"subscriber_key"`
			APN     string `json:"apn"`
			SGWTEID uint32 `json:"sgw_teid"`
			MMETEID uint32 `json:"mme_teid"`
			EBI     uint8  `json:"linked_ebi"`
		} `json:"sessions"`
	}
	if err := decodeStrictJSON(body, &v); err != nil {
		return sessionInventory{}, err
	}
	owner, _, err := net.SplitHostPort(mmeBind)
	if err != nil || v.Schema != "lodestar.sgw.s11-inventory.v1" || peer != v.SGW || owner != v.MME || v.Total == nil || v.Sessions == nil || *v.Total != len(v.Sessions) {
		return sessionInventory{}, errors.New("native inventory origin, owner, schema or row count mismatch")
	}
	out := sessionInventory{Schema: v.Schema, Total: *v.Total, Sessions: make([]sessionView, 0, *v.Total)}
	for _, s := range v.Sessions {
		key, err := hex.DecodeString(s.Key)
		if err != nil || len(key) != 12 || s.ID == 0 || s.APN == "" || s.SGWTEID == 0 || s.MMETEID == 0 || s.EBI < 5 || s.EBI > 15 {
			return sessionInventory{}, errors.New("incomplete native S11 drain target")
		}
		out.Sessions = append(out.Sessions, sessionView{SessionID: strconv.FormatUint(s.ID, 10), IMSI: s.Key, APN: s.APN,
			SGWS11TEID: strconv.FormatUint(uint64(s.SGWTEID), 10), MMEControlTEID: strconv.FormatUint(uint64(s.MMETEID), 10),
			Bearers: []bearerView{{EBI: s.EBI, Type: "default"}}})
	}
	return out, nil
}
