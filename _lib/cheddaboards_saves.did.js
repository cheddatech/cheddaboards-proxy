export const idlFactory = ({ IDL }) => {
  const GameConfig = IDL.Record({
    'minWriteGapSecs' : IDL.Nat,
    'maxSlots' : IDL.Nat,
    'maxBytes' : IDL.Nat,
    'readOnly' : IDL.Bool,
    'enabled' : IDL.Bool,
    'allowPublic' : IDL.Bool,
  });
  const GameUsage = IDL.Record({
    'records' : IDL.Nat,
    'writes' : IDL.Nat,
    'players' : IDL.Nat,
    'bytes' : IDL.Nat,
    'config' : GameConfig,
  });
  const SaveMeta = IDL.Record({
    'slot' : IDL.Nat,
    'version' : IDL.Nat,
    'summary' : IDL.Text,
    'updatedAt' : IDL.Int,
    'bytes' : IDL.Nat,
    'isPublic' : IDL.Bool,
  });
  const Save = IDL.Record({ 'data' : IDL.Vec(IDL.Nat8), 'meta' : SaveMeta });
  const Stats = IDL.Record({
    'writesToday' : IDL.Nat,
    'heapBytes' : IDL.Nat,
    'records' : IDL.Nat,
    'totalWrites' : IDL.Nat,
    'gamesEnabled' : IDL.Nat,
    'conflicts' : IDL.Nat,
    'version' : IDL.Text,
    'cycles' : IDL.Nat,
    'games' : IDL.Nat,
    'memoryBytes' : IDL.Nat,
    'rejected' : IDL.Nat,
    'bytes' : IDL.Nat,
    'writesYesterday' : IDL.Nat,
  });
  const MoveConflict = IDL.Record({
    'to' : SaveMeta,
    'from' : SaveMeta,
    'slot' : IDL.Nat,
  });
  const MoveResult = IDL.Record({
    'moved' : IDL.Vec(IDL.Nat),
    'conflicts' : IDL.Vec(MoveConflict),
  });
  const PutResult = IDL.Variant({
    'ok' : SaveMeta,
    'conflict' : IDL.Opt(SaveMeta),
    'publicNotAllowed' : IDL.Null,
    'invalid' : IDL.Text,
    'notEnabled' : IDL.Null,
    'tooLarge' : IDL.Record({ 'maxBytes' : IDL.Nat }),
    'tooSoon' : IDL.Record({ 'retryAfterSecs' : IDL.Nat }),
    'readOnly' : IDL.Null,
    'badSlot' : IDL.Record({ 'maxSlots' : IDL.Nat }),
  });
  return IDL.Service({
    'deleteGameSaves' : IDL.Func([IDL.Text], [IDL.Nat], []),
    'deletePlayerEverywhere' : IDL.Func([IDL.Text], [IDL.Nat], []),
    'deletePlayerSaves' : IDL.Func([IDL.Text, IDL.Text], [IDL.Nat], []),
    'deleteSave' : IDL.Func([IDL.Text, IDL.Text, IDL.Nat], [IDL.Bool], []),
    'getGameConfig' : IDL.Func([IDL.Text], [IDL.Opt(GameConfig)], ['query']),
    'getGameUsage' : IDL.Func([IDL.Text], [IDL.Opt(GameUsage)], ['query']),
    'getPublicSave' : IDL.Func(
        [IDL.Text, IDL.Text, IDL.Nat],
        [IDL.Opt(Save)],
        ['query'],
      ),
    'getSave' : IDL.Func(
        [IDL.Text, IDL.Text, IDL.Nat],
        [IDL.Opt(Save)],
        ['query'],
      ),
    'getStats' : IDL.Func([], [Stats], ['query']),
    'getVerifier' : IDL.Func([], [IDL.Opt(IDL.Principal)], ['query']),
    'listSaves' : IDL.Func(
        [IDL.Text, IDL.Text],
        [IDL.Vec(SaveMeta)],
        ['query'],
      ),
    'movePlayerSaves' : IDL.Func(
        [IDL.Text, IDL.Text, IDL.Text],
        [MoveResult],
        [],
      ),
    'putSave' : IDL.Func(
        [
          IDL.Text,
          IDL.Text,
          IDL.Nat,
          IDL.Vec(IDL.Nat8),
          IDL.Nat,
          IDL.Text,
          IDL.Bool,
          IDL.Opt(IDL.Text),
        ],
        [PutResult],
        [],
      ),
    'setGameConfig' : IDL.Func([IDL.Text, GameConfig], [GameConfig], []),
    'setVerifier' : IDL.Func([IDL.Opt(IDL.Principal)], [], []),
  });
};
export const init = ({ IDL }) => { return []; };
