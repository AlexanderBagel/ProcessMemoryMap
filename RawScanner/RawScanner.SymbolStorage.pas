////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : RawScanner.SymbolStorage.pas
//  * Purpose   : A class for storing the addresses of
//  *           : all known RawScanner structures
//  * Author    : Alexander (Rouse_) Bagel
//  * Copyright : © Fangorn Wizards Lab 1998 - 2026.
//  * Version   : 1.2.31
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

unit RawScanner.SymbolStorage;

interface

  {$I rawscanner.inc}

uses
  {$IFNDEF FPC}
  Windows,
  {$ENDIF}
  SysUtils,
  Classes,
  Generics.Collections,
  Generics.Defaults,
  RawScanner.Types;

type
  TSymbolDataType = (
    sdtNone,

    // data received from the loader tables
    // [ru] данные полученные от таблиц загрузчика

    sdtLdrData32, sdtLdrEntry32, sdtLdrData64, sdtLdrEntry64,

    // data received from the activation context tables
    // [ru] данные полученные от таблиц контекста активации

    sdtCtxProcess, sdtCtxSystem, sdtCtxToc, sdtCtxTocEntry,
    sdtCtxExtToc, sdtCtxExtTocEntry, sdtCtxAssemblyRoster,
    sdtCtxAssemblyRosterEntry, sdtCtxStrSecHeader, sdtCtxStrSecEntry,
    sdtCtxStrSecEntryData,

    // a separate type for plugins
    // [ru] отдельный тип под плагины

    sdtPluginDescriptor,

    // data using Binary (populated in ModulesData)
    // [ru] данные использующие Binary (заполняются в ModulesData)

    sdtBinaryFirst,

    sdtInstance, sdtExport, sdtEntryPoint,

    sdtUString, sdtAString, // <<< strings only for the disassembler, not displayed in Raw

    // export data
    // [ru] данные экспорта

    sdtEATAddr, sdtEATName, sdtEATOrdinal,

    // import data
    // [ru] данные импорта

    sdtImportTable, sdtImportTable64, sdtImportNameTable, sdtImportNameTable64,
    sdtDelayedImportTable, sdtDelayedImportTable64,
    sdtDelayedImportNameTable, sdtDelayedImportNameTable64,

    // TLS callback data
    // [ru] данные TLS каллбэков

    sdtTlsCallback32, sdtTlsCallback64,

    // relocation list headers
    // [ru] заголовки списков релокейшенов

    sdtRelocation,

    // data from COFF
    // [ru] данные из COFF

    sdtCoffFunction, sdtCoffData,

    // data from DWARF
    // [ru] данные из DWARF

    sdtDwarfFirst,
    sdtDwarfLine, sdtDwarfUnit, sdtDwarfProc, sdtDwarfEndProc, sdtDwarfData,
    sdtDwarfLast,

    // data from the debug directory
    // [ru] данные по отладочной директории

    sdtDebugDir, sdtDbgTypeCodeView,

    // data from PDB
    // [ru] данные из PDB

    sdtPdbFunc, sdtPdbStub, sdtPdbData,

    // structures known to ModulesData
    // [ru] структуры известные ModulesData

    sdtExportDir, sdtImportDescriptor, sdtDelayedImportDescriptor,
    sdtLoadConfig32, sdtLoadConfig64,
    sdtTLSDir32, sdtTLSDir64,
    sdtBoundImportDescriptor, sdtBoundImportForwardRef,

    // populated externally, but in Binary format (via TModuleKey)
    // [ru] заполняется снаружи, но в формате Binary (через TModuleKey)

    sdtDebugMapFunction, sdtDebugMapData,

    sdtBinaryLast,

    // ApiSet redirector structures
    // [ru] структуры ApiSet редиректора

    sdtApiSetNS, sdtApiSetNSEntry, sdtApiSetValueEntry,
    sdtApiSetRedirection, sdtApiSetHashEntry
    );
  TSymbolDataTypes = set of TSymbolDataType;

  TContextData = record
  case TSymbolDataType of
    sdtCtxProcess: (TotalSize: DWORD);
    sdtCtxAssemblyRosterEntry: (ContextVA: ULONG_PTR64; TokID: Integer);
  end;

  TModuleKey = record
    ModuleIndex: Word;
    ListIndex: Integer;
    Param: UInt64;
  end;

  TPluginData = record
    PluginHandle,
    DescriptorHandle: THandle;
    IsFunction: Boolean;
  end;

  TApiSetData = record
    Version: Integer;

    // the address from which the actual data was read
    // [ru] адрес с которого читались реальные данные

    OriginalVA,

    // the address by which the offsets need to be recalculated
    // [ru] адрес по которому нужно пересчитать оффсеты

    RemoteVA: ULONG_PTR64;
    case TSymbolDataType of
      sdtApiSetNS: (NameSpaceSize: Integer);
  end;

  TSymbolData = record
    AddrVA: ULONG_PTR64;
    DataType: TSymbolDataType;
    case TSymbolDataType of
      sdtCtxProcess: (Ctx: TContextData);
      sdtPluginDescriptor: (Plugin: TPluginData);
      sdtExport: (Binary: TModuleKey);
      sdtApiSetNS: (ApiSet: TApiSetData);
  end;

  TSymbolType = (stExport, stExportExactMatch, stAll);

  TRawScannerSymbolStorage = class
  strict private
    class var FInstance: TRawScannerSymbolStorage;
    class destructor ClassDestroy;
  private
    FActive: Boolean;
    FItems, FAddrList: TList<TSymbolData>;
    FItemIndex: TDictionary<ULONG_PTR64, Integer>;
    FLockCount, FStringsCount: Integer;
  public
    constructor Create; virtual;
    destructor Destroy; override;
    class function GetInstance: TRawScannerSymbolStorage;
    procedure Add(Value: TSymbolData);
    function BeginLock: Integer;
    procedure Clear;
    function Count: Integer;
    function EndLock: Integer;
    procedure PrepareForWork;
    function GetDataCountAtAddr(AddrVA: ULONG_PTR64): Integer;
    function GetDataTypeAtAddr(AddrVA: ULONG_PTR64; NextIndex: Integer = 0): TSymbolDataType;
    function GetDataAtAddr(AddrVA: ULONG_PTR64; var Data: TSymbolData; NextIndex: Integer = 0): Boolean;
    function GetExportAtAddr(AddrVA: ULONG_PTR64; AType: TSymbolType;
      var Data: TSymbolData; NextIndex: Integer = 0): Boolean;
    function GetDwarfLineAtAddr(AddrVA: ULONG_PTR64; Limit: Integer;
      SearchDown: Boolean; var Data: TSymbolData): Boolean;
    function GetKnownAddrList(AddrVA: ULONG_PTR64; Size: Cardinal): TList<TSymbolData>;
    function UniqueCount: Integer;
    property Active: Boolean read FActive;
    property StringsCount: Integer read FStringsCount;
  end;

  function SymbolStorage: TRawScannerSymbolStorage;

  function MakeItem(AddrVA: ULONG_PTR64;
    DataType: TSymbolDataType): TSymbolData;

implementation

function SymbolStorage: TRawScannerSymbolStorage;
begin
  Result := TRawScannerSymbolStorage.GetInstance;
end;

function MakeItem(AddrVA: ULONG_PTR64;
  DataType: TSymbolDataType): TSymbolData;
begin
  Result := Default(TSymbolData);
  Result.AddrVA := AddrVA;
  Result.DataType := DataType;
end;

{ TRawScannerSymbolStorage }

procedure TRawScannerSymbolStorage.Add(Value: TSymbolData);
begin
  if FLockCount <> 0 then Exit;
  FActive := False;
  FItems.Add(Value);
  if Value.DataType in [sdtAString, sdtUString] then
    Inc(FStringsCount);
end;

function TRawScannerSymbolStorage.BeginLock: Integer;
begin
  Result := FLockCount;
  Inc(FLockCount);
end;

class destructor TRawScannerSymbolStorage.ClassDestroy;
begin
  FreeAndNil(FInstance);
end;

procedure TRawScannerSymbolStorage.Clear;
begin
  FItems.Clear;
  FAddrList.Clear;
  FItemIndex.Clear;
  FActive := False;
  FStringsCount := 0;
end;

function TRawScannerSymbolStorage.Count: Integer;
begin
  Result := FItems.Count;
end;

constructor TRawScannerSymbolStorage.Create;
begin
  FItems := TList<TSymbolData>.Create(TComparer<TSymbolData>.Construct(
    function (const L, R: TSymbolData): Integer

      function GetSymbolWeight(const ASymbol: TSymbolData): Integer;
      begin
        case ASymbol.DataType of
          sdtDwarfUnit: Result := 0;
          sdtDwarfData: Result := 1;
          sdtCoffData: Result := 2;
          sdtPdbFunc, sdtPdbStub: Result := 4;
          sdtDwarfProc: Result := 5;
          sdtCoffFunction: Result := 6;
          sdtDwarfLine, sdtDwarfEndProc: Result := 7;
        else
          Result := 3;
        end;
      end;

    begin
      if L.AddrVA = R.AddrVA then
      begin
        if GetSymbolWeight(L) = GetSymbolWeight(R) then
          Result := 0
        else
          if GetSymbolWeight(L) < GetSymbolWeight(R) then
            Result := -1
          else
            Result := 1;
      end
      else
        if L.AddrVA < R.AddrVA then
          Result := -1
        else
          Result := 1;
    end));
  FAddrList := TList<TSymbolData>.Create;
  FItemIndex := TDictionary<ULONG_PTR64, Integer>.Create;
end;

destructor TRawScannerSymbolStorage.Destroy;
begin
  FItemIndex.Free;
  FAddrList.Free;
  FItems.Free;
  inherited;
end;

function TRawScannerSymbolStorage.EndLock: Integer;
begin
  Dec(FLockCount);
  Result := FLockCount;
end;

function TRawScannerSymbolStorage.GetDataAtAddr(AddrVA: ULONG_PTR64;
  var Data: TSymbolData; NextIndex: Integer): Boolean;
var
  Index: Integer;
begin
  Result := FItemIndex.TryGetValue(AddrVA, Index);
  if Result then
    Data := FItems.List[Index + NextIndex];
end;

function TRawScannerSymbolStorage.GetDataCountAtAddr(
  AddrVA: ULONG_PTR64): Integer;
var
  I, Index: Integer;
begin
  if FItemIndex.TryGetValue(AddrVA, Index) then
  begin
    Result := 1;
    for I := Index + 1 to FItems.Count - 1 do
      if FItems.List[I].AddrVA = AddrVA then
        Inc(Result)
      else
        Break;
  end
  else
    Result := 0;
end;

function TRawScannerSymbolStorage.GetDataTypeAtAddr(
  AddrVA: ULONG_PTR64; NextIndex: Integer): TSymbolDataType;
var
  Index: Integer;
begin
  if FItemIndex.TryGetValue(AddrVA, Index) then
    Result := FItems.List[Index + NextIndex].DataType
  else
    Result := sdtNone;
end;

function TRawScannerSymbolStorage.GetDwarfLineAtAddr(AddrVA: ULONG_PTR64;
  Limit: Integer; SearchDown: Boolean; var Data: TSymbolData): Boolean;

  function ToDown(Index: Integer): Boolean;
  var
    I: Integer;
  begin
    Result := False;
    for I := Index + 1 to FItems.Count - 1 do
    begin
      if FItems.List[I].AddrVA <> AddrVA then Exit;
      if FItems.List[I].DataType = sdtDwarfLine then
      begin
        Data := FItems.List[I];
        Exit(True);
      end;
    end;
  end;

  function ToUp(Index: Integer): Boolean;
  var
    I: Integer;
  begin
    Result := False;
    for I := Index - 1 downto 0 do
    begin
      if FItems.List[I].AddrVA <> AddrVA then Exit;
      if FItems.List[I].DataType = sdtDwarfLine then
      begin
        Data := FItems.List[I];
        Exit(True);
      end;
    end;
  end;

  function NextAddr(Index: Integer): ULONG_PTR64;
  begin
    if SearchDown then
      Result := AddrVA + UInt64(Index)
    else
      Result := AddrVA - UInt64(Index);
  end;

var
  I, Index: Integer;
  Found: Boolean;
begin
  for I := 0 to Limit do
  begin
    Result := FItemIndex.TryGetValue(NextAddr(I), Index);
    if not Result then Continue;
    Data := FItems.List[Index];
    if Data.DataType = sdtDwarfLine then Break;
    if SearchDown then
      Found := ToDown(Index)
    else
      Found := ToUp(Index);
    if Found then
      Break;
  end;
  Result := Data.DataType = sdtDwarfLine;
end;

function TRawScannerSymbolStorage.GetExportAtAddr(AddrVA: ULONG_PTR64;
  AType: TSymbolType; var Data: TSymbolData; NextIndex: Integer): Boolean;
const
  ExecutableTypes: TSymbolDataTypes =
    [sdtExport, sdtEntryPoint, sdtTlsCallback32, sdtTlsCallback64,
      sdtCoffFunction, sdtDwarfProc, sdtDebugMapFunction, sdtPdbFunc, sdtPdbStub];
var
  I, Index: Integer;
  ItemsIndex: NativeInt;
  MinLimit: ULONG_PTR64;
  Item: TSymbolData;
begin
  Result := FItemIndex.TryGetValue(AddrVA, Index);
  if Result then
  begin
    Data := FItems.List[Index + NextIndex];
    if AType <> stAll then
      Result := Data.DataType in ExecutableTypes;
    if Result then
      Exit;
    Result := (Data.DataType = sdtPluginDescriptor) and (Data.Plugin.IsFunction);
    if Result then
      Exit;
  end;
  if AType <> stExport then Exit;

  Item.AddrVA := AddrVA;
  Item.DataType := sdtCoffFunction;
  // Quick upper bound lock
  FItems.BinarySearch(Item, ItemsIndex);

  MinLimit := (AddrVA - $1000) and not $FFF;
  for I := ItemsIndex downto 0 do
  begin
    Item := FItems.List[I];
    if (Item.AddrVA >= MinLimit) and (Item.AddrVA <= AddrVA) and
      (Item.DataType in ExecutableTypes) then
    begin
      Data := Item;
      Result := True;

      // DWARF data will come first
      // so if we caught a COFF match, then DWARF is most likely above,
      // so we keep looping until we go past the found address

      // [ru] DWARF данные будут идти самыми первыми
      // поэтому если поймали COFF совпадение, то скорее всего DWARF выше,
      // поэтому крутим дальше, пока не выйдем за найденый адрес

      if Item.DataType = sdtCoffFunction then
        MinLimit := Item.AddrVA
      else
        Break;
    end
    else
      if Result then
        Break;
  end;
end;

class function TRawScannerSymbolStorage.GetInstance: TRawScannerSymbolStorage;
begin
  if FInstance = nil then
    FInstance := TRawScannerSymbolStorage.Create;
  Result := FInstance;
end;

function TRawScannerSymbolStorage.GetKnownAddrList(AddrVA: ULONG_PTR64;
  Size: Cardinal): TList<TSymbolData>;
var
  I, Index: Integer;
  MaxLimit: ULONG_PTR64;
  Item: TSymbolData;
begin
  Result := FAddrList;
  FAddrList.Clear;
  MaxLimit := AddrVA + Size;

  if not FItemIndex.TryGetValue(AddrVA, Index) then
  begin
    Index := -1;
    for I := 0 to FItems.Count - 1 do
    begin
      Item := FItems.List[I];
      if (Item.AddrVA >= AddrVA) and (Item.AddrVA < MaxLimit) then
      begin
        Index := I;
        Break;
      end;
    end;
  end;

  if Index < 0 then Exit;

  for I := Index to FItems.Count - 1 do
  begin
    Item := FItems.List[I];
    if (Item.AddrVA >= AddrVA) and (Item.AddrVA < MaxLimit) then
      FAddrList.Add(Item);
  end;
end;

procedure TRawScannerSymbolStorage.PrepareForWork;
var
  I: Integer;
begin

  FItems.Sort;
  FItemIndex.Clear;

  // right now all data is sorted by address
  // and a single address can have many types of information
  // for example, the name of an exported function and a line number from debug info
  // so we will remember the very first occurrence
  // and then work through an enumerator

  // [ru] сейчас все данные отсортированы по адресу
  // причем на один адрес может идти много типов информации
  // например имя экспортированной функции и номер строки из отладочной информации
  // поэтому будем запоминать самое первое вхождение
  // а дальше работать через энумератор

  for I := 0 to FItems.Count - 1 do
    FItemIndex.TryAdd(FItems.List[I].AddrVA, I);

  FActive := FItemIndex.Count > 0;
end;

function TRawScannerSymbolStorage.UniqueCount: Integer;
begin
  Result := FItemIndex.Count;
end;

end.
