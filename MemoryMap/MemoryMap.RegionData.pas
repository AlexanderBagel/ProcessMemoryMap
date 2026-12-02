////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : MemoryMap.RegionData.pas
//  * Purpose   : The class stores information about the region
//  * Author    : Alexander (Rouse_) Bagel
//  * Copyright : © Fangorn Wizards Lab 1998 - 2026.
//  * Version   : 1.4.42
//  * Home Page : http://rouse.drkb.ru
//  * Home Blog : http://alexander-bagel.blogspot.ru
//  ****************************************************************************
//  * Stable Release : https://github.com/AlexanderBagel/ProcessMemoryMap/releases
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

unit MemoryMap.RegionData;

interface

uses
  Winapi.Windows,
  System.Classes,
  System.TypInfo,
  System.SysUtils,
  Generics.Collections,
  MemoryMap.Heaps,
  MemoryMap.Threads,
  MemoryMap.PEImage;

type
  TRegionType = (
    rtDefault,
    rtHeap,
    rtThread,
    rtSystem,
    rtExecutableImage,
    rtExecutableImage64
    );

  TSystemData = record
    Description: ShortString;
    Address: Pointer;
  end;

  TContainItemType = (itHeapBlock, itThreadData,
    itStackFrame, itSEHFrame, itSystem);

  TContainItem = record
    ItemType: TContainItemType;
    function Hash: string;
    case Integer of
      0: (Heap: THeapData);
      1: (ThreadData: TThreadData);
      2: (StackFrame: TThreadStackEntry);
      3: (SEH: TSEHEntry);
      4: (System: TSystemData);
  end;

  TRegionData = class
  private
    FParent: TRegionData;
    FRegionType: TRegionType;
    FMBI: TMemoryBasicInformation;
    FDetails: string;
    FRegionVisible: Boolean;
    FHiddenRegionCount: Integer;
    FTotalRegionSize: NativeUInt;
    FHeap: THeapData;
    FThread: TThreadData;
    FSystemData: TSystemData;
    FSection: TSection;
    FContains: TList<TContainItem>;
    FDirectories: TList<TDirectory>;
    FShared: Boolean;
    FSharedCount: Integer;
    FFiltered: Boolean;
  protected
    procedure IncHiddenRegionCount;
    procedure IncTotalRegionSize(Value: NativeUInt);
    procedure IncTotalHeapSize(Value: NativeUInt);
    procedure SetRegionType(Value: TRegionType);
    procedure SetMBI(const Value: TMemoryBasicInformation);
    procedure SetMBIRegionSize(Value: SIZE_T);
    procedure SetDetails(const Value: string);
    procedure SetRegionVisible(Value: Boolean);
    procedure SetTotalRegionSize(Value: NativeUInt);
    procedure SetParent(const Value: TRegionData);
    procedure SetHeap(const Value: THeapData);
    procedure SetThread(const Value: TThreadData);
    procedure SetThreadIDAndWow(Value: Integer; Wow64: Boolean);
    procedure SetSection(const Value: TSection);
    procedure SetSystemData(const Value: TSystemData);
    procedure SetShared(Value: Boolean);
    procedure SetSharedCount(Value: Integer);
    procedure SetFiltered(Value: Boolean);
  protected
    procedure InitFromString(const Value: string);
    function GetAsString: string;
  public
    constructor Create;
    destructor Destroy; override;
    property RegionType: TRegionType read FRegionType;
    property MBI: TMemoryBasicInformation read FMBI;
    property Details: string read FDetails;
    property RegionVisible: Boolean read FRegionVisible;
    property HiddenRegionCount: Integer read FHiddenRegionCount;
    property Parent: TRegionData read FParent;
    property TotalRegionSize: NativeUInt read FTotalRegionSize;
    property Heap: THeapData read FHeap;
    property Thread: TThreadData read FThread;
    property SystemData: TSystemData read FSystemData;
    property Section: TSection read FSection;
    property Shared: Boolean read FShared;
    property SharedCount: Integer read FSharedCount;
    property Directory: TList<TDirectory> read FDirectories;
    property Contains: TList<TContainItem> read FContains;
    property Filtered: Boolean read FFiltered;
  end;

implementation

{ TContainItem }

function TContainItem.Hash: string;
begin
  Result := IntToStr(Integer(ItemType));
  case ItemType of
    itHeapBlock:
      Result := Result + IntToStr(Heap.ID) + IntToStr(Heap.Entry.Address) +
        IntToStr(Heap.Entry.Size) + IntToStr(Heap.Entry.Flags);
    itThreadData:
      Result := Result +
        GetEnumName(TypeInfo(TThreadInfo), Integer(ThreadData.Flag)) +
        IntToStr(ThreadData.ThreadID) + IntToStr(NativeUInt(ThreadData.Address));
    itStackFrame:
      Result := Result +
        IntToStr(StackFrame.ThreadID) + IntToStr(StackFrame.Data.AddrPC.Offset) +
        IntToStr(StackFrame.Data.AddrFrame.Offset) +
        IntToStr(StackFrame.Data.AddrReturn.Offset);
    itSEHFrame:
      Result := Result +
        IntToStr(SEH.ThreadID) + IntToStr(NativeUInt(SEH.Address)) +
        IntToStr(NativeUInt(SEH.Previous)) +
        IntToStr(NativeUInt(SEH.Handler));
    itSystem:
      Result := Result + string(System.Description) +
        IntToStr(NativeUInt(System.Address));
  end;
end;

{ TRegionData }

constructor TRegionData.Create;
begin
  FRegionVisible := True;
  FContains := TList<TContainItem>.Create;
  FDirectories := TList<TDirectory>.Create;
  FHeap.ID := $FFFFFFFF;
end;

destructor TRegionData.Destroy;
begin
  FDirectories.Free;
  FContains.Free;
  inherited;
end;

function TRegionData.GetAsString: string;
var
  S: TStringList;
  I: Integer;
  Dir: TDirectory;
  CI: TContainItem;

  procedure AddString(const Value: string);
  begin
    if Value = '' then
      S.Add(' ')
    else
      S.Add(Value);
  end;

  procedure AddHeapData(Value: THeapData);
  begin
    S.Add(IntToStr(Value.ID));
    S.Add(BoolToStr(Value.Wow64));
    S.Add(IntToStr(Value.Entry.Address));
    S.Add(IntToStr(Value.Entry.Size));
    S.Add(IntToStr(Value.Entry.Flags));
  end;

  procedure AddThreadData(Value: TThreadData);
  begin
    S.Add(GetEnumName(TypeInfo(TThreadInfo), Integer(Value.Flag)));
    S.Add(IntToStr(Value.ThreadID));
    S.Add(IntToStr(ULONG_PTR(Value.Address)));
    S.Add(BoolToStr(Value.Wow64));
  end;

  procedure AddSystemData(Value: TSystemData);
  begin
    AddString(string(Value.Description));
    S.Add(IntToStr(ULONG_PTR(Value.Address)));
  end;

begin
  S := TStringList.Create;
  try
    S.Add(GetEnumName(TypeInfo(TRegionType), Integer(RegionType)));
    S.Add(IntToStr(ULONG_PTR(MBI.BaseAddress)));
    S.Add(IntToStr(ULONG_PTR(MBI.AllocationBase)));
    S.Add(IntToStr(MBI.AllocationProtect));
    S.Add(IntToStr(MBI.RegionSize));
    S.Add(IntToStr(MBI.State));
    S.Add(IntToStr(MBI.Protect));
    S.Add(IntToStr(MBI.Type_9));
    AddString(Details);
    S.Add(BoolToStr(RegionVisible));
    S.Add(IntToStr(HiddenRegionCount));
    S.Add(IntToStr(TotalRegionSize));
    AddHeapData(Heap);
    AddThreadData(Thread);
    AddSystemData(SystemData);
    AddString(string(Section.Caption));
    S.Add(IntToStr(Section.Address));
    S.Add(IntToStr(Section.Size));
    try
      S.Add(BoolToStr(Section.IsCode));
    except
      S.Add(BoolToStr(Section.IsCode));
    end;
    S.Add(BoolToStr(Section.IsData));
    S.Add(BoolToStr(Shared));
    S.Add(IntToStr(SharedCount));
    S.Add(IntToStr(Directory.Count));
    for I := 0 to Directory.Count - 1 do
    begin
      Dir := Directory[I];
      S.Add(IntToStr(Byte(Dir.Flag)));
      AddString(string(Dir.Caption));
      S.Add(IntToStr(Dir.Address));
      S.Add(IntToStr(Dir.Size));
    end;
    S.Add(IntToStr(Contains.Count));
    for I := 0 to Contains.Count - 1 do
    begin
      CI := Contains[I];
      S.Add(GetEnumName(TypeInfo(TContainItemType), Integer(CI.ItemType)));
      case CI.ItemType of
        itHeapBlock: AddHeapData(CI.Heap);
        itThreadData: AddThreadData(CI.ThreadData);
        itSystem: AddSystemData(CI.System);
      end;
    end;
    S.Delimiter := #9;
    Result := S.DelimitedText;
  finally
    S.Free;
  end;
end;

procedure TRegionData.IncHiddenRegionCount;
begin
  Inc(FHiddenRegionCount);
end;

procedure TRegionData.IncTotalHeapSize(Value: NativeUInt);
begin
  Inc(FHeap.Entry.Size, Value);
end;

procedure TRegionData.IncTotalRegionSize(Value: NativeUInt);
begin
  Inc(FTotalRegionSize, Value);
end;

procedure TRegionData.InitFromString(const Value: string);
var
  S: TStringList;
  I, Cursor: Integer;
  Dir: TDirectory;
  CI: TContainItem;

  function CheckEnumType(CheckValue: Integer): Integer;
  begin
    if CheckValue >= 0 then
      Result := CheckValue
    else
      raise Exception.Create('Wrong enum type.');
  end;

  function NextValue: string;
  begin
    Result := Trim(S[Cursor]);
    Inc(Cursor);
  end;

  function GetHeapData: THeapData;
  begin
    Result.ID := StrToInt64(NextValue);
    Result.Wow64 := StrToBool(NextValue);
    Result.Entry.Address := StrToInt64(NextValue);
    Result.Entry.Size := StrToInt64(NextValue);
    Result.Entry.Flags := StrToInt64(NextValue);
  end;

  function GetThreadData: TThreadData;
  begin
    Result.Flag := TThreadInfo(CheckEnumType(
      GetEnumValue(TypeInfo(TThreadInfo), NextValue)));
    Result.ThreadID := StrToInt64(NextValue);
    Result.Address := Pointer(StrToInt64(NextValue));
    Result.Wow64 := StrToBool(NextValue);
  end;

  function GetSystemData: TSystemData;
  begin
    Result.Description := ShortString(ShortString(Trim(NextValue)));
    Result.Address := Pointer(StrToInt64(NextValue));
  end;

begin
  S := TStringList.Create;
  try
    S.Delimiter := #9;
    S.DelimitedText := Value;
    Cursor := 0;
    FRegionType := TRegionType(CheckEnumType(
      GetEnumValue(TypeInfo(TRegionType), NextValue)));
    FMBI.BaseAddress := Pointer(StrToInt64(NextValue));
    FMBI.AllocationBase := Pointer(StrToInt64(NextValue));
    FMBI.AllocationProtect := StrToInt64(NextValue);
    FMBI.RegionSize := StrToInt64(NextValue);
    FMBI.State := StrToInt64(NextValue);
    FMBI.Protect := StrToInt64(NextValue);
    FMBI.Type_9 := StrToInt64(NextValue);
    FDetails := NextValue;
    FRegionVisible := StrToBool(NextValue);
    FHiddenRegionCount := StrToInt64(NextValue);
    FTotalRegionSize := StrToInt64(NextValue);
    FHeap := GetHeapData;
    FThread := GetThreadData;
    FSystemData := GetSystemData;
    FSection.Caption := ShortString(ShortString(Trim(NextValue)));
    FSection.Address := StrToInt64(NextValue);
    FSection.Size := StrToInt64(NextValue);
    FSection.IsCode := StrToBool(NextValue);
    FSection.IsData := StrToBool(NextValue);
    FShared := StrToBool(NextValue);
    FSharedCount := StrToInt64(NextValue);
    for I := 0 to StrToInt64(NextValue) - 1 do
    begin
      Dir.Flag := TDirectoryFlag(StrToInt64(NextValue));
      Dir.Caption := ShortString(ShortString(Trim(NextValue)));
      Dir.Address := StrToInt64(NextValue);
      Dir.Size := StrToInt64(NextValue);
      Directory.Add(Dir);
    end;
    for I := 0 to StrToInt64(NextValue) - 1 do
    begin
      CI.ItemType := TContainItemType(CheckEnumType(
        GetEnumValue(TypeInfo(TContainItemType), NextValue)));
      case CI.ItemType of
        itHeapBlock: CI.Heap := GetHeapData;
        itThreadData: CI.ThreadData := GetThreadData;
        itSystem: CI.System := GetSystemData;
      end;
      Contains.Add(CI);
    end;
  finally
    S.Free;
  end;
end;

procedure TRegionData.SetHeap(const Value: THeapData);
begin
  FHeap := Value;
end;

procedure TRegionData.SetDetails(const Value: string);
begin
  FDetails := Value;
end;

procedure TRegionData.SetFiltered(Value: Boolean);
begin
  FFiltered := Value;
end;

procedure TRegionData.SetMBI(const Value: TMemoryBasicInformation);
begin
  FMBI := Value;
  FTotalRegionSize := Value.RegionSize;
end;

procedure TRegionData.SetMBIRegionSize(Value: SIZE_T);
begin
  FMBI.RegionSize := Value;
end;

procedure TRegionData.SetRegionType(Value: TRegionType);
begin
  FRegionType := Value;
end;

procedure TRegionData.SetParent(const Value: TRegionData);
begin
  FParent := Value;
end;

procedure TRegionData.SetRegionVisible(Value: Boolean);
begin
  FRegionVisible := Value;
end;

procedure TRegionData.SetSection(const Value: TSection);
begin
  FSection := Value;
end;

procedure TRegionData.SetShared(Value: Boolean);
begin
  FShared := Value;
end;

procedure TRegionData.SetSharedCount(Value: Integer);
begin
  FSharedCount := Value;
end;

procedure TRegionData.SetSystemData(const Value: TSystemData);
begin
  FSystemData := Value;
end;

procedure TRegionData.SetThread(const Value: TThreadData);
begin
  FThread := Value;
end;

procedure TRegionData.SetThreadIDAndWow(Value: Integer; Wow64: Boolean);
begin
  FThread.ThreadID := Value;
  FThread.Wow64 := Wow64;
end;

procedure TRegionData.SetTotalRegionSize(Value: NativeUInt);
begin
  FTotalRegionSize := Value;
end;

end.
