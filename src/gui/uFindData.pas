////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uFindData.pas
//  * Purpose   : Dialog for searching data in process memory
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

unit uFindData;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants,
  System.Classes, Vcl.Graphics, Vcl.Controls, Vcl.Forms, Vcl.Dialogs,
  Vcl.Buttons, Vcl.StdCtrls, Vcl.ExtCtrls, VirtualTrees, StrUtils, Math,

  uBaseForm,
  uSearchResult,
  uSearchEngine,
  FWProgressBar;

type
  TdlgFindData = class(TBaseAppForm)
    Label1: TLabel;
    Label2: TLabel;
    btnCancel: TButton;
    btnSearch: TButton;
    cbSearchInputType: TComboBox;
    cbSearchText: TComboBox;
    pnProgress: TPanel;
    btnHelp: TSpeedButton;
    Label3: TLabel;
    cbSearchScope: TComboBox;
    procedure FormCreate(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure btnSearchClick(Sender: TObject);
    procedure btnCancelClick(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure cbSearchInputTypeChange(Sender: TObject);
    procedure btnHelpClick(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
  private
    FClosePending: Boolean;
    FHasSearchResult: Boolean;
    FProgressBar: TFWProgressBar;
    FSearchCount: Integer;
    FSearchEngine: TSearchEngine;
    FSession: TSearchSession;
    FSessionMode: TSessionMode;
    procedure DoEngineStopped(Sender: TObject);
    procedure DisplayMatchedItems;
    procedure InternalStartSearch(const SearchText: string; SearchType: TSearchType;
      ASession: TSearchSession; Mode: TSessionMode);
    procedure SearchAtSearchPos;
    procedure OnProgress(Processed, Total: Int64);
    procedure SetGuiState(InSearch: Boolean);
    procedure UpdateScopeLock;
  public
    procedure SearchChangesInSession(Session: TSearchSession; Mode: TSessionMode);
    procedure StartSearch(const SearchText: string; SearchType: TSearchType);
    procedure UpdateSearchScope;
  end;

var
  dlgFindData: TdlgFindData;

implementation

uses
  MemoryMap.RegionData,
  uUtils,
  uSettings;

var
  PreviousSearches: TStringList;
  PreviousScope: Integer = 0;
  PreviousSearchType: Integer = 0;

const
  stCaptions: array [TSearchType] of string = (
    'ANSI Text', 'UNICODE Text', 'Hex buffer',
    'Hex Byte (8-bit)', 'Hex Short (16-bit)', 'Hex Long (32-bit)',
    'Hex Long Long (64-bit)', 'Signed Byte (8-bit)',
    'Signed Short (16-bit)', 'Signed Long (32-bit)',
    'Signed Long Long (64-bit)', 'Unsigned Byte (8-bit)',
    'Unsigned Short (16-bit)', 'Unsigned Long (32-bit)',
    'Unsigned Long Long (64-bit)', 'Float (32-bit)', 'Double (64-bit)',
    'Reference to Address', 'Reference to String', 'Mask');

{$R *.dfm}

procedure TdlgFindData.btnCancelClick(Sender: TObject);
begin
  Close;
end;

procedure TdlgFindData.btnHelpClick(Sender: TObject);
begin
  MessageBox(Handle, PChar(
    'You may enter hexadecimal bytes, question marks for unknown bytes or half-bytes, curly braces for a RIP-relative rel32 and square brackets for an absolute address.' + sLineBreak +
    'Spaces are ignored.' + sLineBreak +
    sLineBreak +
    '{AddrVA} - rel32 to AddrVA, calculated from the end of the 4-byte field.' + sLineBreak +
    'If the instruction has an immediate operand after rel32, specify its size: {AddrVA:1}, {AddrVA:2} or {AddrVA:4}, because RIP is relative to the end of the whole instruction.' + sLineBreak +
    '[AddrVA] - absolute address: 4 bytes in a 32-bit process, 8 bytes in a 64-bit one. Use [AddrVA:4] or [AddrVA:8] to set the size explicitly.' + sLineBreak +
    'XX&YY - a byte with a bit mask, matches if (byte AND YY) = XX. For example, 05&C7 matches 05, 0D, 15 ... 3D. XX must have no bits outside YY. "?" in XX is allowed only where YY does not check that half-byte: 4?&F0.' + sLineBreak +
    sLineBreak +
    'For example: (enter without quotes)' + sLineBreak +
    '"E8 {AddrVA}" - to search for CALL instructions at the specified rel32 AddrVA' + sLineBreak +
    '"48 8D 05 {AddrVA}" - to search for LEA RAX, [RIP + rel32] instructions' + sLineBreak +
    '"81 3D {AddrVA:4} ????????" - to search for CMP dword ptr [RIP + rel32], imm32 instructions' + sLineBreak +
    '"68 ???????? E8 {AddrVA} C3" - to search for the instruction sequence push (any imm32) + call rel32 AddrVA + ret' + sLineBreak +
    '"68 [AddrVA:4]" - to search for PUSH instructions at the specified imm32 AddrVA' + sLineBreak +
    '"48 B8 [AddrVA:8]" - to search for MOV RAX, imm64 AddrVA' + sLineBreak +
    '"8D 05&C7 {AddrVA}" - to search for LEA reg32, [RIP + rel32] with any register'),
    PChar('Search Pattern Help'), MB_OK or MB_ICONINFORMATION);
end;

procedure TdlgFindData.btnSearchClick(Sender: TObject);
var
  Index: Integer;
begin
  if PreviousSearches.Count = 0 then
    PreviousSearches.Add(cbSearchText.Text)
  else
  begin
    Index := PreviousSearches.IndexOf(cbSearchText.Text);
    if Index >= 0 then
      PreviousSearches.Delete(Index);
    PreviousSearches.Insert(0, cbSearchText.Text);
  end;
  if (cbSearchScope.ItemIndex < 3) and
    not (TSearchType(cbSearchInputType.ItemIndex) in [stAddrRef, stStringRef]) then
    PreviousScope := cbSearchScope.ItemIndex;
  PreviousSearchType := cbSearchInputType.ItemIndex;
  try
    FProgressBar.Position := 0;
    FHasSearchResult := False;
    FSearchCount := 0;
    SearchAtSearchPos;
  finally
    cbSearchText.Items.Assign(PreviousSearches);
  end;
end;

procedure TdlgFindData.cbSearchInputTypeChange(Sender: TObject);
begin
  if TSearchType(cbSearchInputType.ItemIndex) = stMask then
  begin
    btnHelp.Visible := True;
    cbSearchText.Width := btnHelp.Left - cbSearchInputType.Left - ToDpi(4, FCurrentPPI);;
  end
  else
  begin
    btnHelp.Visible := False;
    cbSearchText.Width := cbSearchInputType.Width;
  end;
  UpdateScopeLock;
end;

procedure TdlgFindData.DisplayMatchedItems;
var
  Idx: Integer;
  PagePresent: Boolean;
  Session: TSearchSession;
begin
  Session := SearchSnapshots.ActiveSession;
  if (Session.Count = 0) and (Session.Mode <> smUpdatePrevious) then
  begin
    PagePresent := Assigned(dlgSearchResult) and
      (dlgSearchResult.GetSearchView(SearchSnapshots.ActiveSession) <> nil);
    if not PagePresent then
    begin
      Idx := SearchSnapshots.ActiveSession.Index;
      SearchSnapshots.Delete(Idx);
    end
    else
      dlgSearchResult.FillSearchSession(SearchSnapshots.ActiveSession);
    Application.MessageBox('No data available', PChar(Caption), MB_ICONINFORMATION);
    Exit;
  end;

  if FSearchEngine.LimitReached then
    Application.MessageBox(PChar(Format(
      'Search stopped: the collection limit (%d matches) was reached.' + sLineBreak +
      'Narrow the pattern or the search scope.', [MaxCollectedMatches])),
      PChar(Caption), MB_ICONINFORMATION);

  if (Session.Count > Settings.SearchLimit) and not FSearchEngine.LimitReached then
    Application.MessageBox(PChar(
      Format('The search limit (%d) has been reached.' + sLineBreak +
       'Found: %d. Only the first %d results are displayed.',
       [Settings.SearchLimit, SearchSnapshots.ActiveSession.Count,
       Settings.SearchLimit])), PChar(Caption), MB_ICONINFORMATION);

  if dlgSearchResult = nil then
  begin
    dlgSearchResult := TdlgSearchResult.Create(Application);
    dlgSearchResult.Show;
  end;

  dlgSearchResult.FillSearchSession(Session);
  Close;
end;

procedure TdlgFindData.DoEngineStopped(Sender: TObject);
begin
  if FClosePending then
    Release
  else
  begin
    SetGuiState(False);
    DisplayMatchedItems;
  end;
end;

procedure TdlgFindData.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  Action := caFree;
end;

procedure TdlgFindData.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
begin
  inherited;
  if FClosePending then
  begin
    CanClose := False;
    Exit;
  end;
  if not FSearchEngine.SearchDone then
  begin
    CanClose := False;
    FSearchEngine.Pause;
    try
      if MessageBox(Handle, PChar('Search operation in progress.' + sLineBreak +
        'Stop it and close the window?'), PChar(Application.Title),
        MB_ICONQUESTION or MB_YESNO or MB_DEFBUTTON2) = ID_YES then
      begin
        FSearchEngine.Stop;
        FClosePending := True;
      end;
    finally
      if not FClosePending then
        FSearchEngine.Resume;
    end;
  end;
end;

procedure TdlgFindData.FormCreate(Sender: TObject);
var
  ProgressHeight: Integer;
begin
  FProgressBar := TFWProgressBar.Create(Self);
  FProgressBar.Parent := pnProgress;
  ProgressHeight := ToDpi(17, FCurrentPPI);
  FProgressBar.SetBounds(0, (pnProgress.Height - ProgressHeight) div 2,
    pnProgress.ClientWidth, ProgressHeight);
  FProgressBar.Max := 1000;
  FProgressBar.Anchors := [akLeft,akTop,akRight];
  for var S in stCaptions do
    cbSearchInputType.Items.Add(S);
  cbSearchInputType.ItemIndex := 0;
  cbSearchText.Items.Assign(PreviousSearches);
  if PreviousSearches.Count > 0 then
    cbSearchText.ItemIndex := 0;
  cbSearchInputType.ItemIndex := PreviousSearchType;
  btnHelp.Visible := False;
  cbSearchText.Width := cbSearchInputType.Width;
  FSearchEngine := TSearchEngine.Create;
  FSearchEngine.OnProgress := OnProgress;
  FSearchEngine.OnStopped := DoEngineStopped;
  UpdateSearchScope;

//  cbSearchInputType.ItemIndex := 1;
//  cbSearchText.Text := '01400B28';
end;

procedure TdlgFindData.FormDestroy(Sender: TObject);
begin
  inherited;
  dlgFindData := nil;
  FSearchEngine.Free;
end;

procedure TdlgFindData.FormShow(Sender: TObject);
begin
  cbSearchText.SetFocus;
end;

procedure TdlgFindData.InternalStartSearch(const SearchText: string;
  SearchType: TSearchType; ASession: TSearchSession; Mode: TSessionMode);
begin
  cbSearchInputType.ItemIndex := Integer(SearchType);
  cbSearchText.Text := SearchText;
  FSession := ASession;
  FSessionMode := Mode;
  Show;
  btnSearch.Click;
end;

procedure TdlgFindData.OnProgress(Processed, Total: Int64);
var
  NewPos: Integer;
  NeedRepaint: Boolean;
begin
  if Total = 0 then
    FProgressBar.Position := 0
  else
  begin
    NewPos := Round(Processed / (Total / 1000));
    NeedRepaint := NewPos - FProgressBar.Position > 10;
    FProgressBar.Position := NewPos;
    FProgressBar.HintLabel.Visible := True;
    FProgressBar.HintLabel.Text := Format('Found: %d', [SearchSnapshots.ActiveSession.Count]);
    if NeedRepaint then
      FProgressBar.Repaint;
  end;
end;

procedure TdlgFindData.SearchAtSearchPos;
begin
  if cbSearchScope.ItemIndex in [0..2] then
    FSearchEngine.ReadCondition := TReadCondition(cbSearchScope.ItemIndex)
  else
    if FSession = nil then
    begin
      FSessionMode := smSubSearch;
      FSession := SearchSnapshots[cbSearchScope.ItemIndex - 3];
    end;
  try
    if FSearchEngine.Search(cbSearchText.Text,
      TSearchType(cbSearchInputType.ItemIndex), FSession, FSessionMode) then
      SetGuiState(True)
    else
      raise Exception.Create(FSearchEngine.LastError);
  finally
    FSessionMode := smNewSession;
    FSession := nil;
  end;
end;

procedure TdlgFindData.SearchChangesInSession(Session: TSearchSession; Mode: TSessionMode);
begin
  cbSearchScope.ItemIndex := 3 + Session.Index;
  cbSearchScope.Enabled := True;
  InternalStartSearch(Session.SearchPattern, Session.SearchType, Session, Mode);
end;

procedure TdlgFindData.SetGuiState(InSearch: Boolean);
var
  CtlEnabled:  Boolean;
begin
  CtlEnabled := not InSearch;
  btnSearch.Enabled := CtlEnabled;
  cbSearchInputType.Enabled := CtlEnabled;
  cbSearchText.Enabled := CtlEnabled;
  cbSearchScope.Enabled := CtlEnabled;
  if CtlEnabled then
    FProgressBar.Position := 0;
end;

procedure TdlgFindData.StartSearch(const SearchText: string;
  SearchType: TSearchType);
begin
  cbSearchInputType.ItemIndex := Integer(SearchType);
  if not (SearchType in [stAddrRef, stStringRef]) then
    PreviousScope := 0;
  UpdateScopeLock;
  InternalStartSearch(SearchText, SearchType, nil, smNewSession);
end;

procedure TdlgFindData.UpdateScopeLock;
begin
  case TSearchType(cbSearchInputType.ItemIndex) of
    stAddrRef, stStringRef:
    begin
      cbSearchScope.Enabled := False;
      cbSearchScope.ItemIndex := 2;
    end;
  else
    cbSearchScope.Enabled := True;
    cbSearchScope.ItemIndex := PreviousScope;
  end;
end;

procedure TdlgFindData.UpdateSearchScope;
var
  I: Integer;
  Pfx: string;
begin
  while cbSearchScope.Items.Count > 3 do
    cbSearchScope.Items.Delete(3);
  for I := 0 to SearchSnapshots.Count - 1 do
  begin
    case SearchSnapshots[I].Mode of
      smSubSearch: Pfx := 'SubSearch -> ';
      smKeepUnchanged: Pfx := 'Unchanged -> ';
      smKeepChanged: Pfx := 'Changed -> ';
    else
      Pfx := '';
    end;
    cbSearchScope.Items.Add(Format('Previos: "%s%s: %s" (%.0n results)', [
      Pfx, stSearchTypeHintCaptions[SearchSnapshots[I].SearchType],
      SearchSnapshots[I].SearchPattern,
      SearchSnapshots[I].Count * 1.0], TFormatSettings.Create('en-US')));
  end;
  cbSearchScope.ItemIndex := PreviousScope;
  UpdateScopeLock;
end;

initialization

  PreviousSearches := TStringList.Create;

finalization

  PreviousSearches.Free;

end.
