package ha

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ad/go-findmy/internal/findmy"
	"github.com/gorilla/websocket"
)

// SupervisorWebsocket is the Home Assistant websocket API behind the Supervisor proxy, open to
// add-ons that declare homeassistant_api.
const SupervisorWebsocket = "ws://supervisor/core/websocket"

// Entity is what Home Assistant made of a tag reported by the app.
type Entity struct {
	EntityID string
	DeviceID string
}

// Registry reads the entity registry of Home Assistant.
type Registry struct {
	URL   string
	Token string
}

type message struct {
	ID      int    `json:"id"`
	Type    string `json:"type"`
	Success bool   `json:"success"`
	Result  []struct {
		EntityID string `json:"entity_id"`
		DeviceID string `json:"device_id"`
		UniqueID string `json:"unique_id"`
	} `json:"result"`
}

func (r Registry) request(ctx context.Context, req any) (*message, error) {
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, r.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("home assistant: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetReadDeadline(deadline)
		conn.SetWriteDeadline(deadline)
	}

	var msg message
	if err := conn.ReadJSON(&msg); err != nil {
		return nil, fmt.Errorf("home assistant: %w", err)
	}
	if msg.Type != "auth_required" {
		return nil, fmt.Errorf("home assistant: unexpected %q message instead of auth_required", msg.Type)
	}
	if err := conn.WriteJSON(map[string]any{"type": "auth", "access_token": r.Token}); err != nil {
		return nil, fmt.Errorf("home assistant: %w", err)
	}
	msg = message{}
	if err := conn.ReadJSON(&msg); err != nil {
		return nil, fmt.Errorf("home assistant: %w", err)
	}
	if msg.Type != "auth_ok" {
		return nil, errors.New("home assistant: the token was refused")
	}

	if err := conn.WriteJSON(req); err != nil {
		return nil, err
	}
	for {
		msg = message{}
		if err := conn.ReadJSON(&msg); err != nil {
			return nil, fmt.Errorf("home assistant: %w", err)
		}
		if msg.Type != "result" || msg.ID != 1 {
			continue
		}
		if !msg.Success {
			return nil, errors.New("home assistant: request rejected")
		}
		return &msg, nil
	}
}

// Trackers returns the entities of the announced tags, by tag ID.
func (r Registry) Trackers(ctx context.Context) (map[string]Entity, error) {
	msg, err := r.request(ctx, map[string]any{"id": 1, "type": "config/entity_registry/list"})
	if err != nil {
		return nil, err
	}
	out := map[string]Entity{}
	for _, e := range msg.Result {
		if id, ok := strings.CutPrefix(e.UniqueID, base+"_"); ok && strings.HasPrefix(e.EntityID, "device_tracker.") {
			out[id] = Entity{EntityID: e.EntityID, DeviceID: e.DeviceID}
		}
	}
	return out, nil
}

// NativeTag contains only the fields needed by the tracker.
type NativeTag struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Model  string         `json:"model"`
	Report *findmy.Report `json:"report,omitempty"`
}

func (r Registry) Push(ctx context.Context, tags []NativeTag, login bool) error {
	_, err := r.request(ctx, map[string]any{"id": 1, "type": "go_findmy/update", "tags": tags, "login_required": login})
	return err
}
