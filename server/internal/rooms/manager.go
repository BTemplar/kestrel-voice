package rooms

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"kvp-server/internal/proto"
	"kvp-server/internal/store"
)

const DefaultRoomID uint32 = 1

var (
	ErrRoomNotFound     = errors.New("rooms: room not found")
	ErrRoomFull         = errors.New("rooms: room is full")
	ErrPermissionDenied = errors.New("rooms: permission denied")
	ErrInvalidRoomName  = errors.New("rooms: invalid room name")
	ErrCannotDeleteRoot = fmt.Errorf("%w: cannot delete default root room (Lobby)", ErrPermissionDenied)
	ErrCannotDeleteLast = fmt.Errorf("%w: cannot delete the last remaining room", ErrPermissionDenied)
)

type RekeyNotice struct {
	RoomID          uint32
	KeyEpoch        uint32
	RoomKey         [32]byte
	RecipientUserID []uint32
}

type JoinResult struct {
	OldRoomID      uint32
	OldRoomName    string
	OldRoomDeleted bool
	OldRoomRekey   *RekeyNotice
	NewRoomID      uint32
	NewRoomName    string
	NewKeyEpoch    uint32
	NewRoomKey     [32]byte
	Changed        bool
}

type LeaveResult struct {
	RoomID      uint32
	RoomName    string
	RoomDeleted bool
	Rekey       *RekeyNotice
}

type DeleteResult struct {
	DeletedRoomID   uint32
	DeletedRoomName string
	DefaultRoomID   uint32
	DefaultRoomName string
	DefaultKeyEpoch uint32
	DefaultRoomKey  [32]byte
	MovedUserIDs    []uint32
}

type roomState struct {
	record   proto.RoomRecord
	keyEpoch uint32
	roomKey  [32]byte
	members  map[uint32]struct{}
}

type Manager struct {
	mu       sync.RWMutex
	store    *store.Store
	rooms    map[uint32]*roomState
	userRoom map[uint32]uint32
	nextID   uint32
}

func randomRoomKey() ([32]byte, error) {
	var k [32]byte
	_, err := rand.Read(k[:])
	return k, err
}

// NewManager loads permanent rooms from store (or seeds Lobby when st is nil).
func NewManager(st *store.Store) (*Manager, error) {
	m := &Manager{
		store:    st,
		rooms:    make(map[uint32]*roomState),
		userRoom: make(map[uint32]uint32),
		nextID:   1,
	}

	var list []store.Room
	if st != nil {
		var err error
		list, err = st.ListRooms()
		if err != nil {
			return nil, err
		}
	} else {
		list = []store.Room{{
			ID:              DefaultRoomID,
			ParentID:        0,
			Name:            "Lobby",
			MaxUsers:        0,
			BitrateLimitBps: 64000,
			MinRolePriority: 0,
			IsPermanent:     true,
		}}
	}

	for _, r := range list {
		rk, err := randomRoomKey()
		if err != nil {
			return nil, err
		}
		m.rooms[r.ID] = &roomState{
			record:   r.ToProto(),
			keyEpoch: 1,
			roomKey:  rk,
			members:  make(map[uint32]struct{}),
		}
		if r.ID >= m.nextID {
			m.nextID = r.ID + 1
		}
	}
	return m, nil
}

func (m *Manager) SnapshotRooms() []proto.RoomRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]proto.RoomRecord, 0, len(m.rooms))
	for _, rs := range m.rooms {
		out = append(out, rs.record)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RoomID < out[j].RoomID })
	return out
}

func (m *Manager) GetRoom(roomID uint32) (proto.RoomRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rs, ok := m.rooms[roomID]
	if !ok {
		return proto.RoomRecord{}, false
	}
	return rs.record, true
}

func (m *Manager) GetUserRoomID(userID uint32) (uint32, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rid, ok := m.userRoom[userID]
	return rid, ok
}

// AssignInitialRoom places a newly authenticated user into roomID (e.g. Lobby=1).
func (m *Manager) AssignInitialRoom(userID uint32, roomID uint32) (uint32, [32]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, ok := m.rooms[roomID]
	if !ok {
		return 0, [32]byte{}, ErrRoomNotFound
	}
	rs.members[userID] = struct{}{}
	m.userRoom[userID] = roomID
	return rs.keyEpoch, rs.roomKey, nil
}

// JoinRoom moves userID to targetRoomID, checking MinRolePriority and MaxUsers,
// rotating the old room's RoomKey for remaining members and cleaning up empty temp rooms.
func (m *Manager) JoinRoom(userID uint32, targetRoomID uint32, rolePriority int32, bypassLimits bool) (*JoinResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	target, ok := m.rooms[targetRoomID]
	if !ok {
		return nil, ErrRoomNotFound
	}
	oldRoomID, hasOld := m.userRoom[userID]
	if hasOld && oldRoomID == targetRoomID {
		return &JoinResult{
			OldRoomID:   oldRoomID,
			OldRoomName: target.record.Name,
			NewRoomID:   targetRoomID,
			NewRoomName: target.record.Name,
			NewKeyEpoch: target.keyEpoch,
			NewRoomKey:  target.roomKey,
			Changed:     false,
		}, nil
	}

	if !bypassLimits {
		if rolePriority < target.record.MinRolePriority {
			return nil, ErrPermissionDenied
		}
		if target.record.MaxUsers > 0 && uint32(len(target.members)) >= target.record.MaxUsers {
			return nil, ErrRoomFull
		}
	}

	res := &JoinResult{
		OldRoomID:   oldRoomID,
		NewRoomID:   targetRoomID,
		NewRoomName: target.record.Name,
		NewKeyEpoch: target.keyEpoch,
		NewRoomKey:  target.roomKey,
		Changed:     true,
	}

	if hasOld {
		if oldRoom, ok := m.rooms[oldRoomID]; ok {
			res.OldRoomName = oldRoom.record.Name
			delete(oldRoom.members, userID)
			if len(oldRoom.members) == 0 && !oldRoom.record.IsPermanent {
				if m.store != nil {
					_ = m.store.DeleteRoom(oldRoomID)
				}
				m.reparentChildrenLocked(oldRoomID)
				delete(m.rooms, oldRoomID)
				res.OldRoomDeleted = true
			} else if len(oldRoom.members) > 0 {
				rekey, err := m.rotateRoomKeyLocked(oldRoom)
				if err != nil {
					return nil, err
				}
				res.OldRoomRekey = rekey
			}
		}
	}

	target.members[userID] = struct{}{}
	m.userRoom[userID] = targetRoomID
	return res, nil
}

// RemoveUser removes userID from their room (disconnect/kick/ghost timeout) and rotates the room's key.
func (m *Manager) RemoveUser(userID uint32) (*LeaveResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	roomID, ok := m.userRoom[userID]
	if !ok {
		return nil, nil
	}
	delete(m.userRoom, userID)

	rs, ok := m.rooms[roomID]
	if !ok {
		return &LeaveResult{RoomID: roomID}, nil
	}
	delete(rs.members, userID)

	res := &LeaveResult{RoomID: roomID, RoomName: rs.record.Name}
	if len(rs.members) == 0 && !rs.record.IsPermanent {
		if m.store != nil {
			_ = m.store.DeleteRoom(roomID)
		}
		m.reparentChildrenLocked(roomID)
		delete(m.rooms, roomID)
		res.RoomDeleted = true
		return res, nil
	}
	if len(rs.members) > 0 {
		rekey, err := m.rotateRoomKeyLocked(rs)
		if err != nil {
			return nil, err
		}
		res.Rekey = rekey
	}
	return res, nil
}

func (m *Manager) reparentChildrenLocked(deletedRoomID uint32) {
	for _, rs := range m.rooms {
		if rs.record.ParentID == deletedRoomID {
			rs.record.ParentID = 0
		}
	}
}

func (m *Manager) rotateRoomKeyLocked(rs *roomState) (*RekeyNotice, error) {
	rk, err := randomRoomKey()
	if err != nil {
		return nil, err
	}
	rs.keyEpoch++
	rs.roomKey = rk
	recipients := make([]uint32, 0, len(rs.members))
	for uid := range rs.members {
		recipients = append(recipients, uid)
	}
	return &RekeyNotice{
		RoomID:          rs.record.RoomID,
		KeyEpoch:        rs.keyEpoch,
		RoomKey:         rs.roomKey,
		RecipientUserID: recipients,
	}, nil
}

// CreateRoom creates a temporary or permanent room if creatorPerms permits it.
// Temporary rooms (isPermanent=false) require PermCreateTempRoom (or PermManageRooms).
// Permanent rooms (isPermanent=true) require strictly PermManageRooms and persist in SQLite.
func (m *Manager) CreateRoom(creatorPerms uint64, parentID, maxUsers uint32, isPermanent bool, name string) (*proto.RoomRecord, error) {
	if isPermanent {
		if creatorPerms&proto.PermManageRooms == 0 {
			return nil, ErrPermissionDenied
		}
	} else {
		if creatorPerms&(proto.PermCreateTempRoom|proto.PermManageRooms) == 0 {
			return nil, ErrPermissionDenied
		}
	}
	name = strings.TrimSpace(name)
	if len(name) < 1 || len(name) > 64 {
		return nil, ErrInvalidRoomName
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if parentID != 0 {
		if _, ok := m.rooms[parentID]; !ok {
			return nil, ErrRoomNotFound
		}
	}

	var rec proto.RoomRecord
	if m.store != nil {
		dbRoom, err := m.store.CreateRoom(parentID, maxUsers, 64000, 0, isPermanent, name)
		if err != nil {
			return nil, err
		}
		rec = dbRoom.ToProto()
	} else {
		id := m.nextID
		m.nextID++
		rec = proto.RoomRecord{
			RoomID:          id,
			ParentID:        parentID,
			MaxUsers:        maxUsers,
			BitrateLimitBps: 64000,
			MinRolePriority: 0,
			IsPermanent:     isPermanent,
			Name:            name,
		}
	}

	rk, err := randomRoomKey()
	if err != nil {
		return nil, err
	}
	m.rooms[rec.RoomID] = &roomState{
		record:   rec,
		keyEpoch: 1,
		roomKey:  rk,
		members:  make(map[uint32]struct{}),
	}
	return &rec, nil
}

// CreateTempRoom creates a temporary room if creatorPerms permits it.
func (m *Manager) CreateTempRoom(creatorPerms uint64, parentID, maxUsers uint32, name string) (*proto.RoomRecord, error) {
	return m.CreateRoom(creatorPerms, parentID, maxUsers, false, name)
}

// DeleteRoom deletes roomID (forbidding root/default Lobby=1 and the last remaining room),
// reparents child rooms to root (parent_id=0), removes it from SQLite, and forcibly moves
// any members inside into Lobby (RoomID=1) with Lobby's current RoomKey and KeyEpoch.
func (m *Manager) DeleteRoom(actorPerms uint64, roomID uint32) (*DeleteResult, error) {
	if actorPerms&proto.PermManageRooms == 0 {
		return nil, ErrPermissionDenied
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if roomID == DefaultRoomID {
		return nil, ErrCannotDeleteRoot
	}
	rs, ok := m.rooms[roomID]
	if !ok {
		return nil, ErrRoomNotFound
	}
	if len(m.rooms) <= 1 {
		return nil, ErrCannotDeleteLast
	}
	lobby, ok := m.rooms[DefaultRoomID]
	if !ok {
		return nil, ErrRoomNotFound
	}

	if m.store != nil {
		if err := m.store.DeleteRoom(roomID); err != nil {
			return nil, err
		}
	}

	m.reparentChildrenLocked(roomID)

	moved := make([]uint32, 0, len(rs.members))
	for uid := range rs.members {
		moved = append(moved, uid)
	}
	sort.Slice(moved, func(i, j int) bool { return moved[i] < moved[j] })

	for _, uid := range moved {
		lobby.members[uid] = struct{}{}
		m.userRoom[uid] = DefaultRoomID
	}
	deletedName := rs.record.Name
	delete(m.rooms, roomID)

	return &DeleteResult{
		DeletedRoomID:   roomID,
		DeletedRoomName: deletedName,
		DefaultRoomID:   DefaultRoomID,
		DefaultRoomName: lobby.record.Name,
		DefaultKeyEpoch: lobby.keyEpoch,
		DefaultRoomKey:  lobby.roomKey,
		MovedUserIDs:    moved,
	}, nil
}

// CanModerate checks permission bits and role priority hierarchy for moderation actions.
func CanModerate(actorID uint32, actorPriority int32, actorPerms uint64, targetID uint32, targetPriority int32, action byte) bool {
	switch action {
	case proto.ModActionPrioritySpeakerOn, proto.ModActionPrioritySpeakerOff:
		if actorPerms&proto.PermMuteOthers == 0 {
			return false
		}
		return actorID == targetID || actorPriority >= targetPriority
	}
	if actorID == targetID {
		return false
	}
	if actorPriority <= targetPriority {
		return false
	}
	switch action {
	case proto.ModActionKick, proto.ModActionBan:
		return actorPerms&proto.PermKickBan != 0
	case proto.ModActionServerMute, proto.ModActionServerUnmute:
		return actorPerms&proto.PermMuteOthers != 0
	case proto.ModActionMoveRoom:
		return actorPerms&proto.PermMoveUsers != 0
	default:
		return false
	}
}
