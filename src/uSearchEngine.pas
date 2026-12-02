////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uSearchEngine.pas
//  * Purpose   : Search engine in a remote process
//  * Author    : Alexander (Rouse_) Bagel
//  * Copyright : © Fangorn Wizards Lab 1998 - 2026.
//  * Version   : 1.7.55
//  * Home Page : http://rouse.drkb.ru
//  * Home Blog : http://alexander-bagel.blogspot.ru
//  ****************************************************************************
//  * Stable Release : https://github.com/AlexanderBagel/ProcessMemoryMap/releases/latest
//  * Latest Source  : https://github.com/AlexanderBagel/ProcessMemoryMap
//  ****************************************************************************
//  *
//  * SPDX-License-Identifier: MPL-2.0
//  * This Source Code Form is subject to the terms of the Mozilla Public
//  * License, v. 2.0. If a copy of the MPL was not distributed with this
//  * file, You can obtain one at http://mozilla.org/MPL/2.0/.
//  *
//  ****************************************************************************
//  *
//  * Support the Project:
//  *
//  * If you found this project useful, you can support its development
//  * on the author's main-project page:
//  *
//  * https://boosty.to/processmemorymap
//  *
//  ****************************************************************************
//

unit uSearchEngine;

interface

uses
  Windows,
  SysUtils,
  StrUtils,
  Classes,
  Math,
  Types,
  Generics.Collections,
  Generics.Defaults,

  MemoryMap.Core,
  MemoryMap.Utils,

  RawScanner.Utils,

  {$IFNDEF UNIT_TEST}
  uSettings,
  {$ENDIF}
  uUtils;

const
  MaxCollectedMatches = 10000;

const
  DefErrTitle = 'Invalid search pattern';
  ErrNotNumber = 'You can only type a number here.';
  ErrNotHex = 'You can only enter numbers and letters from A to F here.';
  ErrNotFloat = 'You can only enter numbers and a period or a comma here.';
  ErrWrongMask = 'Look at the help to the right of the search pattern input field, which describes the valid patterns.';
  ErrNoData = 'No search pattern found.';
  ErrAddrTooBig = 'The address does not fit into 4 bytes (32-bit address space).';

type
  TSearchType = (stAnsi, stUnicode, stBuff,
    stHex8, stHex16, stHex32, stHex64,
    stInt8, stInt16, stInt32, stInt64,
    stUInt8, stUInt16, stUInt32, stUInt64,
    stFloat32, stFloat64,
    stAddrRef, stStringRef, stMask);

  TMatchItem = record
    AddrVA: ULONG_PTR;
    MbiIndex: Integer;
    MaskIndex: Integer;
  end;

  TSearchPage = record
    MBI: TMemoryBasicInformation;
    UseMask: Boolean;
    ReadNextPage: Boolean;
  end;

  TPageList = class(TList<TSearchPage>);

  TSessionMode = (smNewSession, smSubSearch, smKeepUnchanged, smKeepChanged, smUpdatePrevious);

  TSearchSession = class
  private
    FItems: TList<TMatchItem>;
    FPageDict: TDictionary<Pointer, Integer>;
    FPageList: TPageList;
    FParentSession: TSearchSession;
    FMode: TSessionMode;
    FSearchType: TSearchType;
    FSearchPattern: string;
    function GetItem(Index: Integer): TMatchItem;
  protected
    procedure AddSearchResult(AddrVA: ULONG_PTR; const Mbi: TMemoryBasicInformation; MaskIndex: Integer);
    procedure AssignPageList(Value: TSearchSession);
    procedure Clear;
    function RefreshPages(AProcess: THandle; AReadCondition: TReadCondition;
      ACheckBase: Pointer = nil): UInt64;
    procedure Sort;
  public
    constructor Create(const ASearchPattern: string; ASearchType: TSearchType;
      AParentSession: TSearchSession; AMode: TSessionMode);
    destructor Destroy; override;
    function Count: Integer;
    function Index: Integer;
    property Items[Index: Integer]: TMatchItem read GetItem; default;
    property PageList: TPageList read FPageList;
    property ParentSession: TSearchSession read FParentSession;
    property SearchPattern: string read FSearchPattern;
    property SearchType: TSearchType read FSearchType;
    property Mode: TSessionMode read FMode;
  end;

  TSearchSnapshots = class
  private class var
    _SnapshotInstance: TSearchSnapshots;
    class function Exists: Boolean; static;
    class destructor SearchResultStorageRelease;
  private
    FActiveSession: TSearchSession;
    FItems: TObjectList<TSearchSession>;
    FLocked: Boolean;
    function GetItem(Index: Integer): TSearchSession;
  protected
    procedure Lock;
    procedure Unlock;
  public
    constructor Create;
    destructor Destroy; override;
    function Add(PrevIndex: Integer; const SearchPattern: string;
      SearchType: TSearchType; AParentSession: TSearchSession;
      AMode: TSessionMode): TSearchSession;
    function Count: Integer;
    procedure Delete(Index: Integer);
    function GetSearchIndex(ASession: TSearchSession): Integer; overload;
    function GetSearchIndex(const ASearchPattern: string; ASearchType: TSearchType): Integer; overload;
    property ActiveSession: TSearchSession read FActiveSession;
    property Items[Index: Integer]: TSearchSession read GetItem; default;
    property Locked: Boolean read FLocked;
  end;

  TMaskKind = (mkByte, mkWild, mkNibble, mkRel32);
  TMaskEntry = record
    Kind: TMaskKind;
    Value: Byte;
    NibbleMask: Byte;
    Rel32Target: UInt64;

    // Size of the immediate operand (imm8/imm16/imm32) that follows
    // the rel32 field in the same instruction. RIP is relative to the end
    // of the whole instruction, so this size is part of the offset calculation.
    // Example: "cmp dword ptr [rip+X], imm32" is encoded as 81 3D rel32 imm32,
    // so ImmSize = 4 and the mask is "81 3D {X:4} ????????"

    ImmSize: Byte;
  end;
  TMaskPattern = array of TMaskEntry;
  TMaskPatterns = array of TMaskPattern;

  TSearchProgressEvent = procedure(Processed, Total: Int64) of object;
  TSearchMatchEvent = procedure(Address: ULONG_PTR; const MBI: TMemoryBasicInformation; MaskIndex: Integer) of object;

  TSearchJob = record
    Process: THandle;
    AddrVA: Pointer;
    Size, MinPatternSize, MaxPatternSize: NativeInt;
    PreviosSession: TSearchSession;
    RelPresent: Boolean;
    MaskPattern: TMaskPatterns;
    MaskOnly: Boolean;
    Page: TSearchPage;
    SearchBuff: TBytes;
    SessionMode: TSessionMode;
    OnMatch: TSearchMatchEvent;
  end;

  TSearchPool = class(TJobPool<TSearchJob>)
  private
    procedure InternalSearchInBuff(const Job: TSearchJob; Data: PByte; nSize: Integer);
    procedure InternalSearchAsMask(const Job: TSearchJob; Data: PByte; nSize, MaskIndex: Integer);
    function MakeMatchProc(OnMatch: TSearchMatchEvent; AddrVA: ULONG_PTR;
      const MBI: TMemoryBasicInformation; MaskIndex: Integer): TProc;
    procedure SearchRegionWithChunks(const Job: TSearchJob);
  protected
    procedure RunJob(const Job: TSearchJob); override;
  end;

  TSearchEngine = class
  private
    FLastError: string;
    FMaskPattern: TMaskPatterns;
    FLimitReached: Boolean;
    FRefAddrAllocationBase: Pointer;
    FProcess: THandle;
    FProcessLock: TProcessLockHandleList;
    FReadCondition: TReadCondition;
    FRelPresent: Boolean;
    FSearchBuff: TBytes;
    FSearchPool: TSearchPool;
    FSearchResultList: TSearchSession;
    FTotalMem, FProcessed: Int64;
    FOnProgress: TSearchProgressEvent;
    FOnStopped: TNotifyEvent;
    function BuildRefPatterns(Addr: UInt64; IsStringRef: Boolean): Boolean;
    procedure Clear;
    function FillPageList(const SearchPattern: string; SearchType: TSearchType; Session: TSearchSession; Mode: TSessionMode): Boolean;
    procedure HandleMatch(AddrVA: ULONG_PTR; const Mbi: TMemoryBasicInformation; MaskIndex: Integer);
    function MakeMaskPattern(const AMask: string; SearchMode64: Boolean): Boolean;
    function MakeSearchBuff(const SearchPattern: string; SearchType: TSearchType): Boolean;
    procedure DoJobDone(Sender: TObject; const Job: TSearchJob; const Error: string);
    procedure DoPoolStopped(Sender: TObject);
  public
    constructor Create;
    destructor Destroy; override;

    procedure Pause;
    procedure Resume;
    procedure Stop;

    function SearchDone: Boolean;
    function Search(const SearchPattern: string; SearchType: TSearchType;
      ASession: TSearchSession; Mode: TSessionMode): Boolean;
    property ReadCondition: TReadCondition read FReadCondition write FReadCondition;
    property LastError: string read FLastError;
    property LimitReached: Boolean read FLimitReached;
    property OnProgress: TSearchProgressEvent read FOnProgress write FOnProgress;
    property OnStopped: TNotifyEvent read FOnStopped write FOnStopped;
  end;

  function SearchSnapshots: TSearchSnapshots;

implementation

function SearchSnapshots: TSearchSnapshots;
begin
  if TSearchSnapshots._SnapshotInstance = nil then
    TSearchSnapshots._SnapshotInstance := TSearchSnapshots.Create;
  Result := TSearchSnapshots._SnapshotInstance;
end;

{ TSearchSession }

procedure TSearchSession.AddSearchResult(AddrVA: ULONG_PTR;
  const Mbi: TMemoryBasicInformation; MaskIndex: Integer);
var
  MatchItem: TMatchItem;
begin
  MatchItem.AddrVA := AddrVA;
  MatchItem.MaskIndex := MaskIndex;
  FPageDict.TryGetValue(Mbi.BaseAddress, MatchItem.MbiIndex);
  FItems.Add(MatchItem);
end;

procedure TSearchSession.AssignPageList(Value: TSearchSession);
var
  MatchItem: TMatchItem;
  SearchPage: TSearchPage;
begin
  Clear;
  for MatchItem in Value.FItems do
  begin
    SearchPage := Value.FPageList[MatchItem.MbiIndex];
    if not FPageDict.ContainsKey(SearchPage.MBI.BaseAddress) then
      FPageDict.Add(SearchPage.MBI.BaseAddress, FPageList.Add(SearchPage));
  end;
end;

procedure TSearchSession.Clear;
begin
  FItems.Clear;
  FPageDict.Clear;
  FPageList.Clear;
end;

function TSearchSession.Count: Integer;
begin
  Result := FItems.Count;
end;

constructor TSearchSession.Create(const ASearchPattern: string;
  ASearchType: TSearchType; AParentSession: TSearchSession; AMode: TSessionMode);
begin
  FSearchPattern := ASearchPattern;
  FSearchType := ASearchType;
  FMode := AMode;
  FParentSession := AParentSession;
  FItems := TList<TMatchItem>.Create;
  FPageDict := TDictionary<Pointer, Integer>.Create;
  FPageList := TPageList.Create;
end;

destructor TSearchSession.Destroy;
begin
  FItems.Free;
  FPageDict.Free;
  FPageList.Free;
  inherited;
end;

function TSearchSession.GetItem(Index: Integer): TMatchItem;
begin
  Result := FItems[Index];
end;

function TSearchSession.Index: Integer;
begin
  Result := SearchSnapshots.GetSearchIndex(Self);
end;

function TSearchSession.RefreshPages(AProcess: THandle;
  AReadCondition: TReadCondition; ACheckBase: Pointer): UInt64;
var
  pCursor, pWaitCursor: Pointer;
  dwLength: DWORD;
  SearchPage: TSearchPage;
begin
  pCursor := nil;
  pWaitCursor := nil;
  Result := 0;
  SearchPage := Default(TSearchPage);
  while NativeUInt(pCursor) < MemoryMapCore.HighAddress do
  begin
    dwLength := SizeOf(TMemoryBasicInformation);
    if VirtualQueryEx(AProcess,
      pCursor, SearchPage.MBI, dwLength) <> dwLength then
      RaiseLastOSError;
    pCursor := Pointer(NativeUInt(pCursor) + SearchPage.MBI.RegionSize);
    case AReadCondition of
      rcReadIfReadAccessPresent:
        if not CanRead(SearchPage.MBI) then Continue;
      rcReadIfReadWriteAccessPresent:
        if not (CanRead(SearchPage.MBI) and CanWrite(SearchPage.MBI)) then Continue;
      rcReadIfExecuteAccessPresent:
      begin
        if not CanRead(SearchPage.MBI) then Continue;
        SearchPage.UseMask := False;
        if CanExecute(SearchPage.MBI) then
        begin
          if ACheckBase = nil then
            SearchPage.UseMask := True
          else
          begin
            if SearchPage.MBI.AllocationBase = ACheckBase then
              SearchPage.UseMask := True;
            if SearchPage.MBI.Type_9 <> MEM_IMAGE then
              SearchPage.UseMask := True;
          end;
        end
        else
          if ACheckBase = nil then
            Continue;
      end;
      rcReadAllwais:
        if SearchPage.MBI.State <> MEM_COMMIT then Continue;
    end;
    Inc(Result, SearchPage.MBI.RegionSize);
    if SearchPage.MBI.BaseAddress = pWaitCursor then
      FPageList.List[FPageList.Count - 1].ReadNextPage := True;
    pWaitCursor := pCursor;
    FPageDict.Add(SearchPage.MBI.BaseAddress, FPageList.Add(SearchPage));
  end;
end;

procedure TSearchSession.Sort;
begin
  FItems.Sort(TComparer<TMatchItem>.construct(
    function(const A, B: TMatchItem): Integer
    begin
      Result := CompareValue(NativeInt(A.AddrVA), NativeInt(B.AddrVA));
    end));
end;

{ TSearchSnapshots }

function TSearchSnapshots.Add(PrevIndex: Integer; const SearchPattern: string;
  SearchType: TSearchType; AParentSession: TSearchSession; AMode: TSessionMode): TSearchSession;
begin
  if PrevIndex >= 0 then
  begin
    Result := FItems[PrevIndex];
    Result.Clear;
  end
  else
  begin
    Result := TSearchSession.Create(SearchPattern, SearchType, AParentSession, AMode);
    FItems.Add(Result);
  end;
  FActiveSession := Result;
end;

function TSearchSnapshots.Count: Integer;
begin
  Result := FItems.Count;
end;

constructor TSearchSnapshots.Create;
begin
  FItems := TObjectList<TSearchSession>.Create;
end;

procedure TSearchSnapshots.Delete(Index: Integer);
begin
  if FActiveSession = FItems[Index] then
    FActiveSession := nil;
  FItems.Delete(Index);
end;

destructor TSearchSnapshots.Destroy;
begin
  _SnapshotInstance := nil;
  FItems.Free;
  inherited;
end;

class function TSearchSnapshots.Exists: Boolean;
begin
  Result := _SnapshotInstance <> nil;
end;

function TSearchSnapshots.GetItem(Index: Integer): TSearchSession;
begin
  Result := FItems[Index];
end;

function TSearchSnapshots.GetSearchIndex(ASession: TSearchSession): Integer;
begin
  Result := FItems.IndexOf(ASession);
end;

function TSearchSnapshots.GetSearchIndex(const ASearchPattern: string;
  ASearchType: TSearchType): Integer;
var
  I: Integer;
begin
  for I := 0 to FItems.Count - 1 do
    with FItems.List[I] do
    begin
      if (SearchType = ASearchType) and
        (SearchPattern = ASearchPattern) and
        (Mode = smNewSession) then
        Exit(I);
    end;
  Result := -1;
end;

procedure TSearchSnapshots.Lock;
begin
  FLocked := True;
end;

class destructor TSearchSnapshots.SearchResultStorageRelease;
begin
  _SnapshotInstance.Free;
end;

procedure TSearchSnapshots.Unlock;
begin
  FLocked := False;
end;

{ TSearchPool }

procedure TSearchPool.InternalSearchAsMask(const Job: TSearchJob;
  Data: PByte; nSize, MaskIndex: Integer);
const
  Disp32Size = 4;
var
  Idx, MaxStartIdx: Int64;
  PatternByteCount, I, A, Disp: Integer;
  Matched, MatchedFound: Boolean;
  pCur: PByte;
  WorkPatterns: TMaskPatterns;
begin
  if Job.RelPresent then
  begin
    SetLength(WorkPatterns, Length(Job.MaskPattern));
    for I := 0 to Length(Job.MaskPattern) - 1 do
      WorkPatterns[I] := Copy(Job.MaskPattern[I]);
  end
  else
    WorkPatterns := Job.MaskPattern;

  Idx := 0;
  MatchedFound := False;
  while Idx <= nSize - Job.MinPatternSize do
  begin

    Matched := False;

    for I := 0 to Length(WorkPatterns) - 1 do
    begin
      if (MaskIndex >= 0) and (I <> MaskIndex) then
        Continue;

      PatternByteCount := Length(WorkPatterns[I]);
      if Idx + PatternByteCount > nSize then
        Continue;

      if Job.Page.ReadNextPage then
        MaxStartIdx := Job.Size - 1
      else
        MaxStartIdx := Job.Size - PatternByteCount;
      if Idx > MaxStartIdx then Continue;

      if Job.RelPresent then
      begin
        A := 0;
        while A < PatternByteCount do
        begin
          if WorkPatterns[I][A].Kind = mkRel32 then
          begin
            Disp := Int32(
              Int64(WorkPatterns[I][A].Rel32Target) -
              Int64(Int64(Job.AddrVA) + Idx + A + Disp32Size +
              WorkPatterns[I][A].ImmSize));
            WorkPatterns[I][A].Value := Byte(Disp);
            WorkPatterns[I][A + 1].Value := Byte(Disp shr 8);
            WorkPatterns[I][A + 2].Value := Byte(Disp shr 16);
            WorkPatterns[I][A + 3].Value := Byte(Disp shr 24);
            Inc(A, 3);
          end;
          Inc(A);
        end;
      end;

      pCur := @Data[Idx];
      Matched := True;
      for A := 0 to PatternByteCount - 1 do
      begin
        case WorkPatterns[I][A].Kind of
          mkWild: ;
          mkByte, mkRel32:
          begin
            if pCur^ <> WorkPatterns[I][A].Value then
            begin
              Matched := False;
              Break;
            end;
          end;
          mkNibble:
          begin
            if pCur^ and WorkPatterns[I][A].NibbleMask <> WorkPatterns[I][A].Value then
            begin
              Matched := False;
              Break;
            end;
          end;
        end;
        Inc(pCur);
      end;

      if Matched then
      begin
        if ContinueState = jcsCancel then Exit;
        if Job.SessionMode <> smKeepChanged then
        begin
          QueueToMain(MakeMatchProc(Job.OnMatch,
            ULONG_PTR(NativeInt(Job.AddrVA) + Idx), Job.Page.MBI, I));
          Inc(Idx, PatternByteCount);
        end;
        MatchedFound := True;
        Break;
      end;
    end;

    if Job.SessionMode <> smNewSession then
      Break;

    if not Matched then
      Inc(Idx);
  end;

  if (Job.SessionMode = smKeepChanged) and not MatchedFound then
  begin
    if ContinueState = jcsCancel then Exit;
    QueueToMain(MakeMatchProc(Job.OnMatch, ULONG_PTR(Job.AddrVA), Job.Page.MBI, MaskIndex));
  end;
end;

procedure TSearchPool.InternalSearchInBuff(const Job: TSearchJob;
  Data: PByte; nSize: Integer);
var
  pSearch: PByte;
  I, A, LastIdx: NativeInt;
  FoundAddr: ULONG_PTR;
  SearchBuffSize: Integer;
  IsEqual: Boolean;
begin
  pSearch := @Job.SearchBuff[0];
  SearchBuffSize := Length(Job.SearchBuff);
  if SearchBuffSize = 0 then Exit;
  if Job.SessionMode <> smNewSession then
    LastIdx := Min(0, nSize - SearchBuffSize)
  else
    LastIdx := nSize - SearchBuffSize;
  for I := 0 to LastIdx do
  begin
    IsEqual := Data[I] = pSearch[0];
    if IsEqual then
    begin
      A := 1;
      while (A < SearchBuffSize) and (Data[I + A] = pSearch[A]) do
        Inc(A);
      IsEqual := A = SearchBuffSize;
    end;
    if IsEqual = (Job.SessionMode = smKeepChanged) then Continue;
    if ContinueState = jcsCancel then Exit;
    FoundAddr := ULONG_PTR(NativeInt(Job.AddrVA) + I);
    QueueToMain(MakeMatchProc(Job.OnMatch, FoundAddr, Job.Page.MBI, -1));
  end;
end;

function  TSearchPool.MakeMatchProc(OnMatch: TSearchMatchEvent;
  AddrVA: ULONG_PTR; const MBI: TMemoryBasicInformation; MaskIndex: Integer): TProc;
begin
  Result := procedure()
  begin
    OnMatch(AddrVA, MBI, MaskIndex);
  end;
end;

procedure TSearchPool.RunJob(const Job: TSearchJob);
var
  Buff: array of Byte;
  RegionSize: NativeUInt;
  I, BufSize, SearchBuffSize: Integer;
  NextSearchJob: TSearchJob;
  MatchItem: TMatchItem;
begin
  if Job.PreviosSession = nil then
    SearchRegionWithChunks(Job)
  else
  begin
    NextSearchJob := Job;
    SearchBuffSize := Length(NextSearchJob.SearchBuff);
    NextSearchJob.Size := Max(NextSearchJob.MaxPatternSize, SearchBuffSize);
    SetLength(Buff, NextSearchJob.Size);
    for I := 0 to Job.PreviosSession.Count - 1 do
    begin
      MatchItem := Job.PreviosSession[I];
      if Job.SessionMode in [smKeepUnchanged..smUpdatePrevious] then
      begin
        if MatchItem.MaskIndex >= 0 then
          BufSize := Length(Job.MaskPattern[MatchItem.MaskIndex])
        else
          BufSize := SearchBuffSize;
      end
      else
      begin
        BufSize := NextSearchJob.Size;
        MatchItem.MaskIndex := -1;
      end;
      NextSearchJob.AddrVA := Pointer(MatchItem.AddrVA);
      if ReadProcessMemory(Job.Process, NextSearchJob.AddrVA,
        @Buff[0], BufSize, RegionSize) then
      begin
        NextSearchJob.Page := Job.PreviosSession.PageList[MatchItem.MbiIndex];
        if Job.MaskOnly or (Job.Page.UseMask and NextSearchJob.Page.UseMask) then
          InternalSearchAsMask(NextSearchJob, @Buff[0], BufSize, MatchItem.MaskIndex)
        else
          InternalSearchInBuff(NextSearchJob, @Buff[0], BufSize);
      end;
    end;
  end;
end;

procedure TSearchPool.SearchRegionWithChunks(const Job: TSearchJob);
const
  ChunkSize = 4 * 1024 * 1024;
var
  Overlap, Offset, Remaining, ChunkLength, DataSize: NativeInt;
  BytesRead: NativeUInt;
  Buff: TBytes;
  ChunkJob: TSearchJob;
  IsLastChunk, TailLoaded: Boolean;
begin
  Overlap := Max(Max(Job.MaxPatternSize, Length(Job.SearchBuff)) - 1, 0);
  SetLength(Buff, Min(Job.Size, ChunkSize + Overlap) + Overlap);
  ChunkJob := Job;
  Offset := 0;
  while Offset < Job.Size do
  begin
    if ContinueState = jcsCancel then Exit;
    Remaining := Job.Size - Offset;

    IsLastChunk := Remaining <= ChunkSize + Overlap;
    if IsLastChunk then
      ChunkLength := Remaining
    else
      ChunkLength := ChunkSize;

    ChunkJob.AddrVA := Pointer(NativeInt(Job.AddrVA) + Offset);
    ChunkJob.Size := ChunkLength;

    if IsLastChunk then
      DataSize := ChunkLength
    else
      DataSize := ChunkLength + Overlap;
    ChunkJob.Page.ReadNextPage := not IsLastChunk;

    if ReadProcessMemory(Job.Process, ChunkJob.AddrVA,
      @Buff[0], DataSize, BytesRead) then
    begin
      if IsLastChunk and Job.Page.ReadNextPage and (Overlap > 0) then
      begin
        TailLoaded := ReadProcessMemory(Job.Process,
          Pointer(NativeInt(Job.AddrVA) + Job.Size),
          @Buff[DataSize], Overlap, BytesRead);
        ChunkJob.Page.ReadNextPage := TailLoaded;
        if TailLoaded then
          Inc(DataSize, Overlap);
      end;
      if ChunkJob.Page.UseMask then
        InternalSearchAsMask(ChunkJob, @Buff[0], Integer(DataSize), -1)
      else
        InternalSearchInBuff(ChunkJob, @Buff[0], Integer(DataSize));
    end;

    Inc(Offset, ChunkLength);
  end;
end;

{ TSearchEngine }

function TSearchEngine.BuildRefPatterns(Addr: UInt64;
  IsStringRef: Boolean): Boolean;
const

  // LEA / MOV reg, [mem] / MOV [mem], reg opcodes
  RipRegOpcodes: array [0..2] of string = ('89', '8B', '8D');

  // Opcodes with an absolute memory operand in x86 (any reg field is valid)
  AbsMemOpcodes: array [0..5] of string =
    ('80', '81', '83', // ADD/OR/ADC/SBB/AND/SUB/XOR/CMP r/m, imm
     '89', '8B',       // MOV r/m, reg / MOV reg, r/m
     '8D'              // LEA reg, [disp32]
    );

  // MOV r/m, imm opcodes: C6 /0 and C7 /0 only (reg = 1..7 is reserved)
  MovImmOpcodes: array [0..1] of string = ('C6', 'C7');

  // ModR/M with mod = 00 and rm = 101: a memory operand without a base
  // register (RIP + rel32 in x64, absolute disp32 in x86).
  // Mask C7 ignores the reg field (bits 5..3)
  ModrmDispOnly = '05&C7';

  // The same ModR/M for group FF (INC, DEC, CALL, far CALL, JMP, far JMP, PUSH):
  // FF /7 is reserved (#UD), so 3D must be excluded. One bit mask cannot do that,
  // so three entries are used:
  //   05&E7 -> 05, 0D, 15, 1D (reg = /0../3, bits 7..5 = 000)
  //   25&F7 -> 25, 2D         (reg = /4, /5)
  //   35    -> 35             (reg = /6)
  Group5ModrmDispOnly: array [0..2] of string = ('05&E7', '25&F7', '35');

  // ModR/M for C6 /0 and C7 /0 (MOV r/m, imm): only reg = /0, so exactly 05
  ModrmMovImm = '05';

  // MOV reg, imm opcodes: mask F8 ignores the low 3 bits (the register number),
  // covers B8..BF (B0..B7 is mov r8, imm8 and is excluded)
  OpcodeMovRegImm = 'B8&F8';

  // REX prefix with the W bit set: mask FE ignores the REX.B bit, covers 48, 49
  // (MOV r64, imm64: the register is in the opcode, so REX.R and REX.X are not used)
  RexW = '48&FE';

  // ModR/M of CMP reg, imm32 (opcode 81 /7): mod = 11, reg = 111, any rm.
  // Mask F8 ignores the rm field (bits 2..0), covers F8..FF
  ModrmCmpReg = 'F8&F8';

var
  Failed: Boolean;
  Opcode, ModrmValue: string;
  SearchMode64: Boolean;

  procedure AddPattern(const Template: string);
  begin
    if not MakeMaskPattern(Format(Template, [Addr]), SearchMode64) then
      Failed := True;
  end;

begin
  Failed := False;

  SearchMode64 := MemoryMapCore.Process64;

  if (Addr > DWORD(-1)) and not SearchMode64 then
    SearchMode64 := True;

  if not IsStringRef then
  begin
    // CALL / JMP / Jcc rel32
    AddPattern('E8{%X}');
    AddPattern('E9{%X}');
    AddPattern('0F8?{%X}');
  end;

  // MOV EAX, [moffs32] / MOV [moffs32], EAX
  // or
  // MOV RAX, [moffs64] / MOV [moffs64], RAX without REX.W
  AddPattern('A1[%X]');
  AddPattern('A3[%X]');

  if SearchMode64 then
  begin

    if IsStringRef then
      AddPattern('FF35{%X}')
    else
    begin
      // INC / DEC / CALL / far CALL / JMP / far JMP / PUSH [RIP+rel32]
      for ModrmValue in Group5ModrmDispOnly do
        AddPattern('FF' + ModrmValue + '{%X}');
      // MOV RAX, [moffs64] / MOV [moffs64], RAX with REX.W
      AddPattern('48A1[%X]');
      AddPattern('48A3[%X]');
    end;

    // LEA reg, [RIP+rel32] / MOV reg, [RIP+rel32] / MOV [RIP+rel32], reg
    // without REX (32-bit registers) and with REX (64-bit registers, r8-r15)

    for Opcode in RipRegOpcodes do
    begin
      AddPattern(Opcode + ModrmDispOnly + '{%X}');
      AddPattern('4?' + Opcode + ModrmDispOnly + '{%X}');
    end;

    // MOV r64, imm64 (REX.W 48/49 + B8..BF)
    AddPattern(RexW + OpcodeMovRegImm + '[%X]');

    // Instructions with an immediate operand after rel32: RIP is relative
    // to the end of the instruction, so the imm size is given as {X:N}

    // MOV [RIP+rel32], imm32 (C7 /0 only)
    AddPattern('C7' + ModrmMovImm + '{%X:4}????????');
    AddPattern('4?C7' + ModrmMovImm + '{%X:4}????????');
    // MOV byte ptr [RIP+rel32], imm8 (C6 /0 only)
    AddPattern('C6' + ModrmMovImm + '{%X:1}??');
    // CMP / ADD / ... [RIP+rel32], imm32
    AddPattern('81' + ModrmDispOnly + '{%X:4}????????');
    AddPattern('4?81' + ModrmDispOnly + '{%X:4}????????');
    // CMP / ADD / ... [RIP+rel32], imm8
    AddPattern('83' + ModrmDispOnly + '{%X:1}??');
    AddPattern('4?83' + ModrmDispOnly + '{%X:1}??');
    AddPattern('80' + ModrmDispOnly + '{%X:1}??');
  end
  else
  begin

    if IsStringRef then
      AddPattern('FF35[%X]')
    else
      // INC / DEC / CALL / far CALL / JMP / far JMP / PUSH [disp32]
      for ModrmValue in Group5ModrmDispOnly do
        AddPattern('FF' + ModrmValue + '[%X]');

    // MOV / LEA / CMP / ... [disp32]
    for Opcode in AbsMemOpcodes do
      AddPattern(Opcode + ModrmDispOnly + '[%X]');

    // MOV [disp32], imm8 / imm32 (C6 /0, C7 /0 only)
    for Opcode in MovImmOpcodes do
      AddPattern(Opcode + ModrmMovImm + '[%X]');

    // The address as a value

    // PUSH imm32
    AddPattern('68[%X]');
    // MOV reg, imm32 (B8..BF)
    AddPattern(OpcodeMovRegImm + '[%X]');
    // CMP EAX, imm32
    AddPattern('3D[%X]');
    // CMP reg, imm32 (81 F8..FF)
    AddPattern('81' + ModrmCmpReg + '[%X]');
    // MOV [EBP+disp8], imm32
    AddPattern('C745??[%X]');
  end;

  Result := (not Failed) and (Length(FMaskPattern) > 0);
  if (not Result) and (FLastError = '') then
    FLastError := ErrNoData;
end;

procedure TSearchEngine.Clear;
begin
  if Assigned(FProcessLock) then
  begin
    ResumeProcess(FProcessLock);
    FProcessLock := nil;
  end;
  if FProcess <> 0 then
  begin
    CloseHandle(FProcess);
    FProcess := 0;
  end;
end;

constructor TSearchEngine.Create;
begin
  FSearchPool := TSearchPool.Create(0);
  FSearchPool.OnJobDone := DoJobDone;
  FSearchPool.OnStopped := DoPoolStopped;
  FSearchPool.OnBatchDone := DoPoolStopped;
end;

destructor TSearchEngine.Destroy;
var
  SearchWasRunning: Boolean;
begin
  SearchWasRunning := not SearchDone;
  FSearchPool.Free;
  Clear;
  if SearchWasRunning and TSearchSnapshots.Exists then
    SearchSnapshots.Unlock;
  inherited;
end;

procedure TSearchEngine.DoJobDone(Sender: TObject; const Job: TSearchJob;
  const Error: string);
begin
  Inc(FProcessed, Job.Page.MBI.RegionSize);
  if Assigned(FOnProgress) then
    FOnProgress(FProcessed, FTotalMem);
end;

procedure TSearchEngine.DoPoolStopped(Sender: TObject);
begin
  Clear;
  FSearchResultList.Sort;
  SearchSnapshots.Unlock;
  if Assigned(FOnStopped) then
    FOnStopped(Self);
end;

function TSearchEngine.FillPageList(const SearchPattern: string;
  SearchType: TSearchType; Session: TSearchSession; Mode: TSessionMode): Boolean;
var
  Idx: Integer;
  WasNewSession: Boolean;
begin
  if Session <> nil then
    Idx := -1
  else
    Idx := SearchSnapshots.GetSearchIndex(SearchPattern, SearchType);
  WasNewSession := Idx < 0;
  FSearchResultList := SearchSnapshots.Add(Idx, SearchPattern, SearchType, Session, Mode);
  if Session <> nil then
  begin
    FSearchResultList.AssignPageList(Session);
    FTotalMem := Session.Count;
  end
  else
  begin
    if FRelPresent then
      FTotalMem := FSearchResultList.RefreshPages(FProcess, rcReadIfExecuteAccessPresent, FRefAddrAllocationBase)
    else
      FTotalMem := FSearchResultList.RefreshPages(FProcess, ReadCondition);
  end;
  Result := FTotalMem > 0;
  if not Result then
  begin
    FLastError := 'No committed memory regions matching the search conditions were found';
    if WasNewSession then
    begin
      SearchSnapshots.Delete(FSearchResultList.Index);
      FSearchResultList := nil;
    end;
  end;
end;

procedure TSearchEngine.HandleMatch(AddrVA: ULONG_PTR;
  const Mbi: TMemoryBasicInformation; MaskIndex: Integer);
begin
  if FSearchResultList.Count < MaxCollectedMatches then
    FSearchResultList.AddSearchResult(AddrVA, Mbi, MaskIndex);
  if (FSearchResultList.Count >= MaxCollectedMatches) and
    not FSearchPool.Stopped then
  begin
    FSearchPool.OnBatchDone := nil;
    FLimitReached := True;
    Stop;
  end;
end;

function TSearchEngine.MakeMaskPattern(const AMask: string;
  SearchMode64: Boolean): Boolean;
const
  Disp32Size = 4;
  Ptr32Size = 4;
  Ptr64Size = 8;
  NoImm = 0;
  Imm8 = 1;
  Imm16 = 2;
  Imm32 = 4;
  HexPairLen = 2;
  HiNibbleBits = $F0;
  LowNibbleBits = $0F;
  WildCard = '?';
  WthSep = ':';
  BitSep = '&';
  ValidMaskChars = ['0'..'9', 'a'..'f', 'A'..'F'];
  ValidHexChars = ValidMaskChars + [WildCard];

  function GetTargetAndSize(const Value: string;
    out Target: UInt64; var Size: Integer): Boolean;
  var
    AddrText: TStringDynArray;
  begin
    AddrText := Trim(Value).Split([WthSep]);
    Result := TryStrToUInt64('$' + AddrText[0], Target);
    if Result and (Length(AddrText) = 2) then
      Result := TryStrToInt(AddrText[1], Size);
  end;

  function GetMaskedByteAndSize(const Value: string;
    out Target, Size: Integer): Boolean;
  var
    AddrText: TStringDynArray;
  begin
    AddrText := Trim(StringReplace(Value, WildCard, '0', [rfReplaceAll])).Split([BitSep]);
    Result := TryStrToInt('$' + AddrText[0], Target);
    if Result and (Length(AddrText) = 2) then
      Result := TryStrToInt('$' + AddrText[1], Size);
  end;

var
  I, Idx, Len, EndBrace, PtCount, TmpVal,
  AddrSize, ImmSize, MaskPos, MaskVal: Integer;
  Target: UInt64;
  HiWild, LowWild, ValPresent, RelFound: Boolean;
  NibbleMask: Byte;
  Pattern: TMaskPattern;
begin
  Result := False;
  Idx := 1;
  PtCount := 0;
  ValPresent := False;
  RelFound := False;
  Len := Length(AMask);
  while Idx <= Len do
  begin

    if AMask[Idx] = ' ' then
    begin
      Inc(Idx);
      Continue;
    end;

    if AMask[Idx] = '{' then
    begin
      EndBrace := PosEx('}', AMask, Idx);
      if EndBrace = 0 then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;

      ImmSize := NoImm;
      if not (GetTargetAndSize(Copy(AMask, Idx + 1, EndBrace - Idx - 1),
        Target, ImmSize) and (ImmSize in [NoImm, Imm8, Imm16, Imm32])) then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;
      SetLength(Pattern, PtCount + Disp32Size);
      Pattern[PtCount].Kind := mkRel32;
      Pattern[PtCount].Rel32Target := Target;
      Pattern[PtCount].ImmSize := ImmSize;
      Inc(PtCount, Disp32Size);
      Idx := EndBrace + 1;
      RelFound := True;
      Continue;
    end;

    if AMask[Idx] = '[' then
    begin
      EndBrace := PosEx(']', AMask, Idx);
      if EndBrace = 0 then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;

      AddrSize := IfThen(SearchMode64, Ptr64Size, Ptr32Size);
      if not (GetTargetAndSize(Copy(AMask, Idx + 1, EndBrace - Idx - 1),
        Target, AddrSize) and (AddrSize in [Ptr32Size, Ptr64Size])) then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;

      if (AddrSize = Ptr32Size) and (Target > DWORD(-1)) then
      begin
        FLastError := ErrAddrTooBig;
        Exit;
      end;

      SetLength(Pattern, PtCount + AddrSize);
      for I := 0 to AddrSize - 1 do
        Pattern[PtCount + I].Value := Byte(Target shr (I shl 3));
      Inc(PtCount, AddrSize);
      Idx := EndBrace + 1;
      ValPresent := True;
      Continue;
    end;

    if (Idx = Len) or
      not (CharInSet(AMask[Idx], ValidHexChars) and CharInSet(AMask[Idx + 1], ValidHexChars)) then
    begin
      FLastError := ErrWrongMask;
      Exit;
    end;

    HiWild := AMask[Idx] = WildCard;
    LowWild := AMask[Idx + 1] = WildCard;

    if (Idx + HexPairLen <= Len) and (AMask[Idx + HexPairLen] = BitSep) then
    begin
      MaskPos := Idx + HexPairLen + 1;
      MaskVal := 0;
      if (HiWild and LowWild) or (MaskPos + HexPairLen - 1 > Len) or
        not GetMaskedByteAndSize(Copy(AMask, Idx, 5), TmpVal, MaskVal) then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;

      if (HiWild and (MaskVal and HiNibbleBits <> 0)) or
        (LowWild and (MaskVal and LowNibbleBits <> 0)) or
        (MaskVal = 0) or (TmpVal and not MaskVal <> 0) then
      begin
        FLastError := ErrWrongMask;
        Exit;
      end;

      SetLength(Pattern, PtCount + 1);
      Pattern[PtCount].Kind := mkNibble;
      Pattern[PtCount].Value := Byte(TmpVal);
      Pattern[PtCount].NibbleMask := Byte(MaskVal);
      ValPresent := True;
      Inc(PtCount);
      Inc(Idx, HexPairLen + 1 + HexPairLen);
      Continue;
    end;

    if LowWild and HiWild then
    begin
      SetLength(Pattern, PtCount + 1);
      Pattern[PtCount].Kind := mkWild;
      Inc(PtCount);
      Inc(Idx, 2);
      Continue;
    end;

    if LowWild or HiWild then
    begin
      if LowWild then
      begin
        NibbleMask := $F0;
        if not TryStrToInt('$' + AMask[Idx] + '0', TmpVal) then
        begin
          FLastError := ErrWrongMask;
          Exit;
        end;
      end
      else
      begin
        NibbleMask := $0F;
        if not TryStrToInt('$' + AMask[Idx + 1], TmpVal) then
        begin
          FLastError := ErrWrongMask;
          Exit;
        end;
      end;
      SetLength(Pattern, PtCount + 1);
      Pattern[PtCount].Kind := mkNibble;
      Pattern[PtCount].Value := Byte(TmpVal);
      Pattern[PtCount].NibbleMask := NibbleMask;
      ValPresent := True;
      Inc(PtCount);
      Inc(Idx, 2);
      Continue;
    end;

    if not TryStrToInt('$' + AMask[Idx] + AMask[Idx + 1], TmpVal) then
    begin
      FLastError := ErrWrongMask;
      Exit;
    end;
    SetLength(Pattern, PtCount + 1);
    Pattern[PtCount].Value := Byte(TmpVal);
    ValPresent := True;
    Inc(PtCount);
    Inc(Idx, 2);

  end;

  Result := (PtCount > 0) and (RelFound or ValPresent);
  if not Result then
  begin
    FLastError := ErrNoData;
    Exit;
  end;

  SetLength(FMaskPattern, Length(FMaskPattern) + 1);
  FMaskPattern[High(FMaskPattern)] := Pattern;
  if RelFound then
    FRelPresent := True;
end;

function TSearchEngine.MakeSearchBuff(const SearchPattern: string;
  SearchType: TSearchType): Boolean;
var
  AnsiBuff: AnsiString;
  UnicodeBuff: string;
  I, ByteCount: Integer;
  LoPartPresent: Boolean;
  ByteValue: Byte;
  IntBuf: Int64;
  UIntBuf: UInt64;
  SingleBuff: Single;
  DoubleBuff: Double;
  MBI: TMemoryBasicInformation;
  dwLength: DWORD;
begin
  Result := False;
  FRefAddrAllocationBase := nil;
  SetLength(FSearchBuff, 0);
  if SearchPattern = '' then
  begin
    FLastError := ErrNoData;
    Exit;
  end;
  IntBuf := 0;
  UIntBuf := 0;
  if SearchType in [stBuff, stHex8..stHex64, stAddrRef, stStringRef] then
  begin
    UnicodeBuff := StringReplace(SearchPattern, ' ', '', [rfReplaceAll]);
    UnicodeBuff := StringReplace(UnicodeBuff, '$', '', [rfReplaceAll]);
    UnicodeBuff := StringReplace(UnicodeBuff, '0x', '', [rfReplaceAll]);
    if UnicodeBuff = '' then
    begin
      FLastError := ErrNoData;
      Exit;
    end;
  end;
  SetLength(FMaskPattern, 0);
  FRelPresent := False;
  case SearchType of
    stAnsi:
    begin
      AnsiBuff := AnsiString(SearchPattern);
      SetLength(FSearchBuff, Length(AnsiBuff));
      Move(AnsiBuff[1], FSearchBuff[0], Length(AnsiBuff));
    end;
    stUnicode:
    begin
      UnicodeBuff := SearchPattern;
      SetLength(FSearchBuff, Length(UnicodeBuff) shl 1);
      Move(UnicodeBuff[1], FSearchBuff[0], Length(FSearchBuff));
    end;
    stBuff:
    begin
      SetLength(FSearchBuff, Length(UnicodeBuff));
      LoPartPresent := False;
      ByteValue := 0;
      ByteCount := 0;
      for I := 1 to Length(UnicodeBuff) do
      begin
        if CharInSet(UnicodeBuff[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
        begin
          if LoPartPresent then
          begin
            ByteValue := ByteValue shl 4;
            Inc(ByteValue, StrToInt('$' + UnicodeBuff[I]));
            FSearchBuff[ByteCount] := ByteValue;
            LoPartPresent := False;
            Inc(ByteCount);
          end
          else
          begin
            ByteValue := StrToInt('$' + UnicodeBuff[I]);
            LoPartPresent := True;
          end;
        end
        else
        begin
          FLastError := ErrNotHex;
          Exit;
        end;
      end;
      if LoPartPresent then
        FSearchBuff[ByteCount] := ByteValue;
      SetLength(FSearchBuff, ByteCount);
    end;
    stHex8..stHex64:
    begin
      if not TryStrToUInt64('$' + UnicodeBuff, UIntBuf) then
      begin
        FLastError := ErrNotHex;
        Exit;
      end;
    end;
    stInt8..stInt64:
    begin
      if not TryStrToInt64(SearchPattern, IntBuf) then
      begin
        FLastError := ErrNotNumber;
        Exit;
      end;
    end;
    stUInt8..stUInt64:
    begin
      if not TryStrToUInt64(SearchPattern, UIntBuf) then
      begin
        FLastError := ErrNotNumber;
        Exit;
      end;
    end;
    stFloat32:
    begin
      UnicodeBuff := StringReplace(SearchPattern, ',', FormatSettings.DecimalSeparator, [rfReplaceAll]);
      UnicodeBuff := StringReplace(UnicodeBuff, '.', FormatSettings.DecimalSeparator, [rfReplaceAll]);
      if not TryStrToFloat(UnicodeBuff, SingleBuff) then
      begin
        FLastError := ErrNotFloat;
        Exit;
      end;
    end;
    stFloat64:
    begin
      UnicodeBuff := StringReplace(SearchPattern, ',', FormatSettings.DecimalSeparator, [rfReplaceAll]);
      UnicodeBuff := StringReplace(UnicodeBuff, '.', FormatSettings.DecimalSeparator, [rfReplaceAll]);
      if not TryStrToFloat(UnicodeBuff, DoubleBuff) then
      begin
        FLastError := ErrNotFloat;
        Exit;
      end;
    end;
    stAddrRef, stStringRef:
    begin
      if not TryStrToUInt64('$' + UnicodeBuff, UIntBuf) then
      begin
        FLastError := ErrNotHex;
        Exit;
      end;
      dwLength := SizeOf(TMemoryBasicInformation);
      if VirtualQueryEx(FProcess, Pointer(UIntBuf), MBI, dwLength) = dwLength then
        FRefAddrAllocationBase := MBI.AllocationBase
      else
      begin
        FLastError := SysErrorMessage(GetLastError);
        Exit;
      end;
      SetLength(FSearchBuff, IfThen(MemoryMapCore.Process64, 8, 4));
      Move(UIntBuf, FSearchBuff[0], Length(FSearchBuff));
      Exit(BuildRefPatterns(UIntBuf, SearchType = stStringRef));
    end;
    stMask:
      Exit(MakeMaskPattern(Trim(SearchPattern), MemoryMapCore.Process64));
  end;

  case SearchType of
    stHex8, stInt8, stUInt8: SetLength(FSearchBuff, 1);
    stHex16, stInt16, stUInt16: SetLength(FSearchBuff, 2);
    stHex32, stInt32, stUInt32, stFloat32: SetLength(FSearchBuff, 4);
    stHex64, stInt64, stUInt64, stFloat64, stAddrRef, stStringRef: SetLength(FSearchBuff, 8);
  end;

  case SearchType of
    stHex8..stHex64, stUInt8..stUInt64, stAddrRef, stStringRef: Move(UIntBuf, FSearchBuff[0], Length(FSearchBuff));
    stInt8..stInt64: Move(IntBuf, FSearchBuff[0], Length(FSearchBuff));
    stFloat32: Move(SingleBuff, FSearchBuff[0], Length(FSearchBuff));
    stFloat64: Move(DoubleBuff, FSearchBuff[0], Length(FSearchBuff));
  end;

  Result := Length(FSearchBuff) > 0;
  if not Result then
    FLastError := ErrNoData;
end;

procedure TSearchEngine.Pause;
begin
  FSearchPool.Pause;
end;

procedure TSearchEngine.Resume;
begin
  FSearchPool.Resume;
end;

function TSearchEngine.Search(const SearchPattern: string;
  SearchType: TSearchType; ASession: TSearchSession;
  Mode: TSessionMode): Boolean;
var
  SearchPage: TSearchPage;
  Job: TSearchJob;
  I, PtLen: Integer;
begin
  FLastError := '';
  FProcessed := 0;
  Result := False;
  FProcess := OpenProcessWithReconnect;
  FProcessLock := nil;
  FLimitReached := False;
  {$IFNDEF UNIT_TEST}
  if Settings.SuspendProcess then
  {$ENDIF}
    FProcessLock := SuspendProcess(MemoryMapCore.PID);
  try
    Result := MakeSearchBuff(SearchPattern, SearchType) and
      FillPageList(SearchPattern, SearchType, ASession, Mode);
    if not Result then Exit;
    Job := Default(TSearchJob);
    Job.Process := FProcess;
    Job.PreviosSession := ASession;
    Job.RelPresent := FRelPresent;
    Job.MaskPattern := FMaskPattern;
    Job.SearchBuff := FSearchBuff;
    Job.Page.UseMask := SearchType in [stAddrRef..stMask];
    Job.MaskOnly := SearchType = stMask;
    Job.SessionMode := Mode;
    if Job.Page.UseMask then
    begin
      Job.MaxPatternSize := 0;
      Job.MinPatternSize := MaxInt;
      for I := 0 to Length(Job.MaskPattern) - 1 do
      begin
        PtLen := Length(Job.MaskPattern[I]);
        Job.MaxPatternSize := Max(Job.MaxPatternSize, PtLen);
        Job.MinPatternSize := Min(Job.MinPatternSize, PtLen);
      end;
    end;
    Job.OnMatch := HandleMatch;
    SearchSnapshots.Lock;
    if ASession <> nil then
      FSearchPool.Push(Job)
    else
    begin
      for SearchPage in FSearchResultList.PageList do
      begin
        Job.AddrVA := SearchPage.MBI.BaseAddress;
        Job.Size := NativeInt(SearchPage.MBI.RegionSize);
        Job.Page := SearchPage;
        Job.Page.UseMask := (Job.Page.UseMask and (SearchType in [stAddrRef..stMask])) or Job.MaskOnly;
        FSearchPool.Push(Job);
      end;
    end;
  finally
    if not Result then
      Clear;
  end;
end;

function TSearchEngine.SearchDone: Boolean;
begin
  Result := FSearchPool.Done = FSearchPool.Total;
end;

procedure TSearchEngine.Stop;
begin
  FSearchPool.OnJobDone := nil;
  FSearchPool.Stop;
end;

end.
