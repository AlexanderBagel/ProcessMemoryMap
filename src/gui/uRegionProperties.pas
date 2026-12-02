////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uRegionProperties.pas
//  * Purpose   : Dialog for displaying data at a specified address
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

unit uRegionProperties;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants,
  System.Classes, Vcl.Graphics, Vcl.Controls, Vcl.Forms, Vcl.Dialogs,
  Vcl.StdCtrls, Vcl.ComCtrls, Winapi.PsAPI, Vcl.Menus, Vcl.ExtCtrls,

  MemoryMap.Utils,
  MemoryMap.Core,
  MemoryMap.RegionData,
  MemoryMap.Threads,
  MemoryMap.NtDll,
  MemoryMap.Workset,

  RawScanner.Core,
  RawScanner.Image.Pe,
  RawScanner.SymbolStorage,
  RawScanner.Types,
  RawScanner.CoffDwarf,

  uBaseForm,
  uDumpDisplayUtils,
  ScaledCtrls;

type
  TDumpFunc = reference to function (Process: THandle; Address: Pointer): string;
  TdlgRegionProps = class(TBaseAppForm)
    edProperties: TRichEdit;
    mnuPopup: TPopupMenu;
    mnuCopy: TMenuItem;
    N1: TMenuItem;
    mnuRefresh: TMenuItem;
    N2: TMenuItem;
    mnuShowAsDisassembly: TMenuItem;
    mnuGotoAddress: TMenuItem;
    N3: TMenuItem;
    mnuDasmMode: TMenuItem;
    mnuDasmMode86: TMenuItem;
    mnuDasmMode64: TMenuItem;
    mnuDasmModeAuto: TMenuItem;
    SelectAll1: TMenuItem;
    mnuTopMostWnd: TMenuItem;
    tmrAutoRefresh: TTimer;
    mnuReference: TMenuItem;
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure mnuCopyClick(Sender: TObject);
    procedure mnuRefreshClick(Sender: TObject);
    procedure mnuShowAsDisassemblyClick(Sender: TObject);
    procedure mnuGotoAddressClick(Sender: TObject);
    procedure mnuPopupPopup(Sender: TObject);
    procedure mnuDasmModeAutoClick(Sender: TObject);
    procedure SelectAll1Click(Sender: TObject);
    procedure mnuTopMostWndClick(Sender: TObject);
    procedure FormActivate(Sender: TObject);
    procedure FormDeactivate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure FormCreate(Sender: TObject);
    procedure tmrAutoRefreshTimer(Sender: TObject);
    procedure edPropertiesMouseDown(Sender: TObject; Button: TMouseButton;
      Shift: TShiftState; X, Y: Integer);
    procedure edPropertiesMouseUp(Sender: TObject; Button: TMouseButton;
      Shift: TShiftState; X, Y: Integer);
    procedure mnuReferenceClick(Sender: TObject);
  private
    FCloseAction: TCloseAction;
    FProcess: THandle;
    FCurerntAddr: Pointer;
    FSelectedAddr: ULONG_PTR;
    FShowAsDisassembly: Boolean;
    FDAsmMode: TDasmMode;
    FDisassemblyModeInited: Boolean;
    procedure Add(const Value: string); overload;
    procedure Add(AFunc: TDumpFunc; Process: THandle; Address: Pointer); overload;
    procedure DropActivePtr;
    procedure RefreshData;
    procedure StartQuery(Value: Pointer);
    procedure ShowInfoFromMBI(Process: THandle;
      const MBI: TMemoryBasicInformation; Address: Pointer; var ACaption: string);
  public
    function GetSelectedAddr: ULONG_PTR;
    procedure ShowPropertyAtAddr(Value: Pointer);
  end;

var
  dlgRegionProps: TdlgRegionProps;
  ActiveRegionProps: TdlgRegionProps;

implementation

uses
  uUtils,
  uSettings,
  uDisplayUtils,
  uFindData,
  uSearchEngine;

const
  DefCaption = '(%d) Process Memory Map - Region Properties [0x%x]';

var
  ShowCounter, TotalCounter: Integer;

{$R *.dfm}

{ TdlgRegionProps }

procedure TdlgRegionProps.Add(AFunc: TDumpFunc;
  Process: THandle; Address: Pointer);
var
  Value: string;
begin
  try
    Value := AFunc(Process, Address);
  except
    on E: ENoMoreDataException do
      if E.Overflow then
        Value := Value + '...no more data';
    on E: Exception do
      Value := Value + sLineBreak + E.ClassName + ': ' + E.Message;
  end;
  try
    edProperties.Lines.Add(Value);
  except
    if edProperties.Lines.Count = 0 then
      raise;
  end;
end;

procedure TdlgRegionProps.DropActivePtr;
begin
  if ActiveRegionProps = Self then
    ActiveRegionProps := nil;
end;

procedure TdlgRegionProps.edPropertiesMouseDown(Sender: TObject;
  Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  tmrAutoRefresh.Enabled := False;
end;

procedure TdlgRegionProps.edPropertiesMouseUp(Sender: TObject;
  Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  tmrAutoRefresh.Enabled := Settings.AutoRefresh;
end;

procedure TdlgRegionProps.Add(const Value: string);
begin
  edProperties.Lines.Add(Value);
end;

procedure TdlgRegionProps.FormActivate(Sender: TObject);
begin
  ActiveRegionProps := Self;
end;

procedure TdlgRegionProps.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  Dec(TotalCounter);
  if TotalCounter = 0 then
    ShowCounter := 0;
  Action := FCloseAction;
end;

procedure TdlgRegionProps.FormCreate(Sender: TObject);
begin
  inherited;
  Inc(ShowCounter);
  Inc(TotalCounter);
  tmrAutoRefresh.Interval := Settings.AutoRefreshDelay;
  tmrAutoRefresh.Enabled := Settings.AutoRefresh;
end;

procedure TdlgRegionProps.FormDeactivate(Sender: TObject);
begin
  DropActivePtr;
end;

procedure TdlgRegionProps.FormDestroy(Sender: TObject);
begin
  DropActivePtr;
end;

function TdlgRegionProps.GetSelectedAddr: ULONG_PTR;
var
  HexAddr: Int64;
begin
  FSelectedAddr := 0;
  if HexValueToInt64(edProperties.SelText, HexAddr) then
    FSelectedAddr := ULONG_PTR(HexAddr);
  if FSelectedAddr = 0 then
  begin
    var S := Trim(edProperties.SelText);
    var StartText := Pos('/', S);
    if StartText > 0 then
    begin
      S := Copy(S, StartText + 1, Length(S));
      if (S.Length > 0) and (S[1] = '/') then
        S[1] := ' ';
      S := Trim(S);
    end;
    FSelectedAddr := MemoryMapCore.DebugMapData.GetAddrFromDescription(S);
  end;
  Result := FSelectedAddr;
end;

procedure TdlgRegionProps.mnuCopyClick(Sender: TObject);
begin
  edProperties.CopyToClipboard;
end;

procedure TdlgRegionProps.mnuGotoAddressClick(Sender: TObject);
begin
  if FSelectedAddr <> 0 then
  begin
    dlgRegionProps := TdlgRegionProps.Create(Application);
    dlgRegionProps.ShowPropertyAtAddr(Pointer(FSelectedAddr));
  end;
end;

procedure TdlgRegionProps.mnuPopupPopup(Sender: TObject);
begin
  mnuGotoAddress.Enabled := GetSelectedAddr <> 0;
  mnuReference.Visible := mnuGotoAddress.Enabled;
  if mnuReference.Visible then
    mnuReference.Caption := 'Search Reference to ' + IntToHex(FSelectedAddr, 1);
end;

procedure TdlgRegionProps.mnuReferenceClick(Sender: TObject);
begin
  if dlgFindData = nil then
    dlgFindData := TdlgFindData.Create(Application);
  dlgFindData.StartSearch(IntToHex(FSelectedAddr, 1), stAddrRef);
end;

procedure TdlgRegionProps.mnuRefreshClick(Sender: TObject);
begin
  RefreshData;
end;

procedure TdlgRegionProps.mnuShowAsDisassemblyClick(Sender: TObject);
begin
  FShowAsDisassembly := mnuShowAsDisassembly.Checked;
  edProperties.Lines.BeginUpdate;
  try
    edProperties.Lines.Clear;
    StartQuery(FCurerntAddr);
  finally
    edProperties.Lines.EndUpdate;;
  end;
end;

procedure TdlgRegionProps.mnuTopMostWndClick(Sender: TObject);
begin
  mnuTopMostWnd.Checked := not mnuTopMostWnd.Checked;
  if mnuTopMostWnd.Checked then
    FormStyle := fsStayOnTop
  else
    FormStyle := fsNormal;
end;

procedure TdlgRegionProps.RefreshData;
var
  ThumbPos, SelS, SelE: Integer;
begin
  edProperties.Lines.BeginUpdate;
  try
    ThumbPos := SendMessage(edProperties.Handle, EM_GETFIRSTVISIBLELINE, 0, 0);
    SelS := edProperties.SelStart;
    SelE := edProperties.SelLength;
    edProperties.Lines.Clear;
    StartQuery(FCurerntAddr);
    SendMessage(edProperties.Handle, EM_LINESCROLL, 0, ThumbPos);
    if SelE <> 0 then
      SendMessage(edProperties.Handle, EM_SETSEL, SelS, SelS + SelE);
  finally
    edProperties.Lines.EndUpdate;
  end;
end;

procedure TdlgRegionProps.SelectAll1Click(Sender: TObject);
begin
  edProperties.SelectAll;
end;

procedure TdlgRegionProps.ShowInfoFromMBI(Process: THandle;
  const MBI: TMemoryBasicInformation; Address: Pointer; var ACaption: string);
var
  Workset: TWorkset;
  Shared: Boolean;
  SharedCount: Byte;
  AddrInfo: TAddrInfo;
begin
  SetCurrentModuleName('');
  Add('AllocationBase: ' + UInt64ToStr(ULONG_PTR(MBI.AllocationBase)));
  Add('RegionSize: ' + SizeToStr(MBI.RegionSize));
  Add('Type: ' + ExtractRegionTypeString(MBI));
  Add('Access: ' + ExtractAccessString(MBI.Protect));
  Add('Initail Access: ' + ExtractInitialAccessString(MBI.AllocationProtect));
  Workset := TWorkset.Create(Process);
  try
    Workset.GetPageSharedInfo(Pointer(ULONG_PTR(Address) and
     {$IFDEF WIN32}$FFFFF000{$ELSE}$FFFFFFFFFFFFF000{$ENDIF}), Shared, SharedCount);
  finally
    Workset.Free;
  end;
  Add('Shared: ' + BoolToStr(Shared, True));
  Add('Shared count: ' + IntToStr(SharedCount));

  if CollectAddrInfo(Address, AddrInfo) then
  begin
    if AddrInfo.Area <> '' then
      Add(Format('Area: %s', [AddrInfo.Area]));
    if AddrInfo.MappedFilePath <> '' then
    begin
      ACaption := ACaption + ' "' + ExtractFileName(AddrInfo.MappedFilePath) + '"';
      Add('Mapped file: ' + AddrInfo.MappedFilePath);
      if AddrInfo.IsExecutable then
      begin
        SetCurrentModuleName(ExtractFileName(AddrInfo.MappedFilePath));
        if AddrInfo.SectionName <> '' then
          Add(Format('Section: %s, size: %s', [AddrInfo.SectionName, SizeToStr2(AddrInfo.SectionSize)]));
        if AddrInfo.DirectoryName <> '' then
          Add(Format('Directory: %s', [AddrInfo.DirectoryName]));
        if AddrInfo.FuncName <> '' then
        begin
          if AddrInfo.FuncOffset = 0 then
            Add(Format('Function: %s', [AddrInfo.FuncName]))
          else
            Add(Format('Function: %s+0x%X', [AddrInfo.FuncName, AddrInfo.FuncOffset]));
        end;
      end
      else
        Add(' -> No Executable PE Image!!!');
    end;
  end;
end;

procedure TdlgRegionProps.ShowPropertyAtAddr(Value: Pointer);
begin
  FCloseAction := caFree;
  StartQuery(Value);
  Show;
end;

procedure TdlgRegionProps.StartQuery(Value: Pointer);
const
  KUSER_SHARED_DATA_ADDR = Pointer($7FFE0000);

  function GetPageAddr: Pointer;
  begin
    Result := Pointer(NativeUInt(Value) and not $FFF);
  end;

  function CheckThreadData(AFlag: TThreadInfo; Use32AddrMode: Boolean): Boolean;
  begin
    case AFlag of
      tiTEB:
      begin
        {$IFDEF WIN32}
        Add(DumpThread32, FProcess, Value);
        {$ELSE}
        if Use32AddrMode then
          Add(DumpThread32, FProcess, Value)
        else
          Add(DumpThread64 ,FProcess, Value);
        {$ENDIF}
        Result := True;
      end;
      tiOleTlsData:
      begin
        {$IFDEF WIN32}
        Add(DumpOleTlsData32, FProcess, Value);
        {$ELSE}
        if Use32AddrMode then
          Add(DumpOleTlsData32, FProcess, Value)
        else
          Add(DumpOleTlsData64, FProcess, Value);
        {$ENDIF}
        Result := True;
      end;
    else
      Result := False;
    end;
  end;

const
  DAsmModeStr: array [Boolean] of string = ('x86', 'x64');

var
  MBI: TMemoryBasicInformation;
  dwLength: Cardinal;
  ProcessLock: TProcessLockHandleList;
  Index: Integer;
  ARegion: TRegionData;
  Item: TContainItem;
  Dasm64Mode: Boolean;
  ACaption: string;
begin
  FCurerntAddr := Value;
  ProcessLock := nil;
  FProcess := OpenProcessWithReconnect;
  try
    ACaption := Format(DefCaption, [ShowCounter, ULONG_PTR(Value)]);
    edProperties.Lines.Add('Info at address: ' + UInt64ToStr(ULONG_PTR(Value)));
    if Settings.SuspendProcess then
      ProcessLock := SuspendProcess(MemoryMapCore.PID);
    try
      dwLength := SizeOf(TMemoryBasicInformation);
      if VirtualQueryEx(FProcess,
        Pointer(Value), MBI, dwLength) <> dwLength then
      begin
        if GetLastError = ERROR_INVALID_PARAMETER then
          raise EOSError.CreateFmt('Invalid address: %p', [Value]);
        RaiseLastOSError;
      end;

      if not FDisassemblyModeInited then
      begin
        case MBI.Protect of
          PAGE_EXECUTE,
          PAGE_EXECUTE_READ,
          PAGE_EXECUTE_READWRITE,
          PAGE_EXECUTE_WRITECOPY:
            FShowAsDisassembly := True;
        else
          FShowAsDisassembly := False;
        end;
        FDisassemblyModeInited := True;
      end;
      mnuShowAsDisassembly.Checked := FShowAsDisassembly;

      ShowInfoFromMBI(FProcess, MBI, Value, ACaption);

      if FShowAsDisassembly then
      begin
        Add(Disassembly(FProcess, Value, FDAsmMode, Dasm64Mode));
        ACaption := ACaption + ' Mode: ' + DAsmModeStr[Dasm64Mode];
        Exit;
      end;

      {$MESSAGE 'Все структуры перенести в SymbolStorage'}

      if Value = KUSER_SHARED_DATA_ADDR then
      begin
        Add(DumpKUserSharedData, FProcess, Value);
        ACaption := ACaption + ' KUSER_SHARED_DATA';
        Exit;
      end;

      {$IFDEF WIN64}
      if Value = MemoryMapCore.PebWow64BaseAddress then
      begin
        Add(DumpPEB32, FProcess, Value);
        ACaption := ACaption + ' PebWow64';
        Exit;
      end;
      {$ENDIF}

      if Value = MemoryMapCore.PebBaseAddress then
      begin
        {$IFDEF WIN32}
        Add(DumpPEB32 ,FProcess, Value);
        ACaption := ACaption + ' Peb32';
        {$ELSE}
        Add(DumpPEB64, FProcess, Value);
        ACaption := ACaption + ' Peb64';
        {$ENDIF}
        Exit;
      end;

      if CheckPEImage(FProcess, Value) then
      begin
        Add(DumpPEHeader, FProcess, Value);
        Exit;
      end;

      // output the info the region begins with (described directly in Region)
      // [ru] вывод информации с которой начинается регион (описана непосредственно в Region)

      if MemoryMapCore.GetRegionIndex(Value, Index) then
      begin
        ARegion := MemoryMapCore.GetRegionAtUnfilteredIndex(Index);
        if (ARegion.RegionType = rtThread) then
          if CheckThreadData(ARegion.Thread.Flag, ARegion.Thread.Wow64) then
            Exit;
      end;

      // output the info that is part of the region (located in Region.Contains)
      // [ru] вывод информации которая является частью региона (находится в Region.Contains)

      if MemoryMapCore.GetRegionIndex(GetPageAddr, Index) then
      begin
        ARegion := MemoryMapCore.GetRegionAtUnfilteredIndex(Index);
        if (ARegion.RegionType = rtThread) then
          for Item in ARegion.Contains do
            case Item.ItemType of
              itThreadData:
              begin
                if (Item.ThreadData.Address = Value) and
                (CheckThreadData(Item.ThreadData.Flag, Item.ThreadData.Wow64)) then
                  Exit;
              end;
            end;
      end;

      {$IFDEF WIN64}
      if Value = Pointer(MemoryMapCore.PEBWow64.ProcessParameters) then
      begin
        Add(DumpProcessParameters32, FProcess, Value);
        ACaption := ACaption + ' ProcessParameters32';
        Exit;
      end;
      {$ENDIF}

      if Value = MemoryMapCore.PEB.ProcessParameters then
      begin
        {$IFDEF WIN32}
        Add(DumpProcessParameters32, FProcess, Value);
        ACaption := ACaption + ' ProcessParameters32';
        {$ELSE}
        Add(DumpProcessParameters64, FProcess, Value);
        ACaption := ACaption + ' ProcessParameters64';
        {$ENDIF}
        Exit;
      end;

      Add(DumpMemory, FProcess, Value);
    finally
      Caption := ACaption;
      edProperties.SelStart := 0;
      if Settings.SuspendProcess then
        ResumeProcess(ProcessLock);
    end;
  finally
    CloseHandle(FProcess);
  end;
end;

procedure TdlgRegionProps.tmrAutoRefreshTimer(Sender: TObject);
begin
  tmrAutoRefresh.Enabled := False;
  try
    RefreshData;
  finally
    tmrAutoRefresh.Enabled := True;
  end;
end;

procedure TdlgRegionProps.mnuDasmModeAutoClick(Sender: TObject);
var
  NewDAsmMode: TDasmMode;
begin
  NewDAsmMode := TDasmMode(TMenuItem(Sender).Tag);
  if FDAsmMode = NewDAsmMode then Exit;
  FDAsmMode := NewDAsmMode;
  TMenuItem(Sender).Checked := True;
  if mnuShowAsDisassembly.Checked then
  begin
    edProperties.Lines.BeginUpdate;
    try
      edProperties.Lines.Clear;
      StartQuery(FCurerntAddr);
    finally
      edProperties.Lines.EndUpdate;;
    end;
  end;
end;

end.
