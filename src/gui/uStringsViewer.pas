////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uStringsViewer.pas
//  * Purpose   : Dialog for displaying a list of strings in a remote process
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

unit uStringsViewer;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants,
  System.Classes, System.StrUtils, System.Math, Vcl.Graphics,
  Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Vcl.Menus,
  Generics.Collections, Generics.Defaults,

  VirtualTrees,
  VirtualTrees.BaseAncestorVCL,
  VirtualTrees.BaseTree,
  VirtualTrees.AncestorVCL,
  VirtualTrees.Types,

  uBaseForm,

  RawScanner.Core,
  RawScanner.Image.Pe,
  RawScanner.SymbolStorage,
  RawScanner.Types;

type
  TStringInfo = record
    ModuleIdx, SectionIdx, DirIdx, StringIdx: Integer;
  end;

  TdlgStringsViewer = class(TBaseAppForm)
    lvStrings: TVirtualStringTree;
    pmCopy: TPopupMenu;
    mnuGotoAddress: TMenuItem;
    mnuSeparator1: TMenuItem;
    mnuCopyAddress: TMenuItem;
    mnuCopyFunctionName: TMenuItem;
    mnuCopyLine: TMenuItem;
    mnuOpenInExplorer: TMenuItem;
    mnuReference: TMenuItem;
    procedure FormCreate(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormShow(Sender: TObject);
    procedure lvStringsGetText(Sender: TBaseVirtualTree; Node: PVirtualNode;
      Column: TColumnIndex; TextType: TVSTTextType; var CellText: string);
    procedure mnuGotoAddressClick(Sender: TObject);
    procedure lvStringsDblClick(Sender: TObject);
    procedure FormKeyPress(Sender: TObject; var Key: Char);
    procedure FormDestroy(Sender: TObject);
    procedure mnuCopyAddressClick(Sender: TObject);
    procedure mnuCopyFunctionNameClick(Sender: TObject);
    procedure mnuCopyLineClick(Sender: TObject);
    procedure lvStringsHeaderClick(Sender: TVTHeader;
      HitInfo: TVTHeaderHitInfo);
    procedure mnuOpenInExplorerClick(Sender: TObject);
    procedure FormAfterMonitorDpiChanged(Sender: TObject; OldDPI,
      NewDPI: Integer);
    procedure pmCopyPopup(Sender: TObject);
    procedure mnuReferenceClick(Sender: TObject);
    procedure lvStringsAfterCellPaint(Sender: TBaseVirtualTree;
      TargetCanvas: TCanvas; Node: PVirtualNode; Column: TColumnIndex;
      CellRect: TRect);
    procedure lvStringsBeforeItemErase(Sender: TBaseVirtualTree;
      TargetCanvas: TCanvas; Node: PVirtualNode; ItemRect: TRect;
      var ItemColor: TColor; var EraseAction: TItemEraseAction);
  private
    FSearchString: string;
    FStringsData: TList<TStringInfo>;
    FFilter: TList<Integer>;
    FLockClose: Boolean;
    function BuildFilter(const Value: string; Source: TList<Integer>): TList<Integer>;
    function GetAddress: ULONG_PTR64;
    function GetSectionName(PEImage: TRawPEImage; const StringInfo: TStringInfo): string;
    function IsStringMatch(const StringInfo: TStringInfo; const Value: string): Boolean;
    procedure RebuildFilter;
    procedure ReloadNodes;
    procedure ReloadWithStrings;
    procedure InitStrings;
    function TryApplyFilter(const Value: string;
      NarrowCurrentFilter, ReloadAfterApply: Boolean): Boolean;
    procedure UpdateFilter(NewFilter: TList<Integer>; NeedReloadNodes: Boolean);
  public
    procedure ShowStrings;
  end;

var
  dlgStringsViewer: TdlgStringsViewer;

implementation

uses
  Clipbrd,
  uProcessMM,
  uSettings,
  uUtils,
  uRegionProperties,
  uFindData,
  uSearchEngine,
  uDumpDisplayUtils;

const
  RootCaption = 'Process Memory Map - Strings';
  TypeString: array [Boolean] of string = ('ANSI', 'UNICODE');

{$R *.dfm}

{ TdlgStringsViewer }

function TdlgStringsViewer.BuildFilter(const Value: string;
  Source: TList<Integer>): TList<Integer>;
var
  I: Integer;
begin
  Result := TList<Integer>.Create;
  if Value = '' then
  begin
    Result.Capacity := FStringsData.Count;
    for I := 0 to FStringsData.Count - 1 do
      Result.Add(I);
    Exit;
  end;
  if Source = nil then
  begin
    for I := 0 to FStringsData.Count - 1 do
      if IsStringMatch(FStringsData.List[I], Value) then
        Result.Add(I);
  end
  else
  begin
    for I := 0 to Source.Count - 1 do
      if IsStringMatch(FStringsData.List[Source[I]], Value) then
        Result.Add(Source[I]);
  end;
end;

procedure TdlgStringsViewer.FormAfterMonitorDpiChanged(Sender: TObject; OldDPI,
  NewDPI: Integer);
begin
  FixVirtualStringTreeDpiBug(lvStrings);
end;

procedure TdlgStringsViewer.FormClose(Sender: TObject;
  var Action: TCloseAction);
begin
  if FLockClose then
    Action := caNone
  else
  begin
    Action := caFree;
    dlgStringsViewer := nil;
  end;
end;

procedure TdlgStringsViewer.FormCreate(Sender: TObject);
begin
  lvStrings.DoubleBuffered := True;
  FStringsData := TList<TStringInfo>.Create;
  FFilter := TList<Integer>.Create;
end;

procedure TdlgStringsViewer.FormDestroy(Sender: TObject);
begin
  FFilter.Free;
  FStringsData.Free;
end;

procedure TdlgStringsViewer.FormKeyPress(Sender: TObject; var Key: Char);
var
  TmpString, ClipboardString: string;
  IsFilterChanged: Boolean;
begin
  if Key = #8 then
  begin
    if FSearchString = '' then Exit;
    Delete(FSearchString, Length(FSearchString), 1);
    RebuildFilter;
    Exit;
  end;
  if Key = #22 then
  begin
    ClipboardString := AnsiUpperCase(Trim(Clipboard.AsText));
    if ClipboardString = '' then Exit;
    TmpString := '';
    IsFilterChanged := False;
    while TmpString <> ClipboardString do
    begin
      TmpString := TmpString + ClipboardString[Length(TmpString) + 1];
      if not TryApplyFilter(TmpString, Length(TmpString) > 1, False) then
        Break;
      IsFilterChanged := True;
    end;
    if IsFilterChanged then
      ReloadNodes;
  end;
  if Key = #27 then
  begin
    if FSearchString = '' then
    begin
      Close;
      Exit;
    end;
    FSearchString := '';
    RebuildFilter;
    Exit;
  end;
  if Key < #32 then Exit;
  TryApplyFilter(FSearchString + AnsiUpperCase(Key), True, True);
end;

procedure TdlgStringsViewer.FormShow(Sender: TObject);
begin
  if not Settings.LoadStrings then
  begin
    FLockClose := True;
    try
      ReloadWithStrings;
    finally
      FLockClose := False;
    end;
  end;
  InitStrings;
end;

function TdlgStringsViewer.GetAddress: ULONG_PTR64;
var
  E: TVTVirtualNodeEnumerator;
  Index: TStringInfo;
begin
  Result := 0;
  E := lvStrings.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit;
  Index := FStringsData.List[FFilter[E.Current.Index]];
  Result := RawScannerCore.Modules.Items[Index.ModuleIdx].Strings[Index.StringIdx].AddrVA;
end;

function TdlgStringsViewer.GetSectionName(PEImage: TRawPEImage;
  const StringInfo: TStringInfo): string;
var
  Section: TImageSectionHeaderEx;
begin
  if PEImage.SectionAtIndex(StringInfo.SectionIdx, Section) then
  begin
    if StringInfo.DirIdx >= 0 then
      Result := Format('%s (%s)', [Section.DisplayName, DataDirectoriesName[StringInfo.DirIdx]])
    else
      if Section.Characteristics and IMAGE_SCN_MEM_EXECUTE <> 0 then
        Result := Format('%s (executable)', [Section.DisplayName])
      else
        Result := Section.DisplayName;
  end
  else
    Result := '';
end;

procedure TdlgStringsViewer.InitStrings;
var
  I, A, Z: Integer;
  Image: TRawPEImage;
  AddrRva: UInt32;
  Section: TSectionData;
  Index: TStringInfo;
  HitInfo: TVTHeaderHitInfo;
begin
  Z := 0;
  FStringsData.Count := SymbolStorage.StringsCount;
  for I := 0 to RawScannerCore.Modules.Items.Count - 1 do
  begin
    Image := RawScannerCore.Modules.Items[I];
    for A := 0 to Image.Strings.Count - 1 do
    begin
      Index.StringIdx := A;
      Index.ModuleIdx := I;
      AddrRva := Image.VaToRva(Image.Strings[A].AddrVA);
      Index.DirIdx := Image.DirectoryIndexFromRva(AddrRva);
      if Image.GetSectionData(AddrRva, Section) then
        Index.SectionIdx := Section.Index
      else
        Index.SectionIdx := -1;
      FStringsData[Z] := Index;
      Inc(Z);
    end;
  end;
  lvStrings.Header.SortDirection := sdDescending;
  lvStrings.Header.SortColumn := 0;
  HitInfo.Column := 0;
  lvStringsHeaderClick(nil, HitInfo);
end;

function TdlgStringsViewer.IsStringMatch(const StringInfo: TStringInfo;
  const Value: string): Boolean;
var
  PEImage: TRawPEImage;
begin
  Result := False;
  PEImage := RawScannerCore.Modules.Items[StringInfo.ModuleIdx];
  if StringInfo.StringIdx >= PEImage.Strings.Count then Exit;
  Result := Pos(Value,
    AnsiUpperCase(PEImage.Strings.List[StringInfo.StringIdx].Data)) > 0;
  if Result then Exit;
  Result := Pos(Value,
    IntToHex(PEImage.Strings.List[StringInfo.StringIdx].AddrVA, 1)) > 0;
end;

procedure TdlgStringsViewer.lvStringsAfterCellPaint(Sender: TBaseVirtualTree;
  TargetCanvas: TCanvas; Node: PVirtualNode; Column: TColumnIndex;
  CellRect: TRect);
const
  ColumnAddress = 0;
  ColumnData = 4;
var
  CellText, UpperCellText, MatchText: string;
  SkipLength, MatchPos, MatchLength: Integer;
  TextStartX, TextHeight: Integer;
  HighlightPt: TPoint;
begin
  if FSearchString = '' then Exit;

  CellText := lvStrings.Text[Node, Column];

  case Column of
    ColumnAddress: SkipLength := 2; // skip '0x'
    ColumnData: SkipLength := 0;
  else
    Exit;
  end;

  TextStartX := CellRect.Left +
    lvStrings.GetDisplayRect(Node, Column, True).Left -
    lvStrings.GetDisplayRect(Node, Column, False).Left +
    lvStrings.TextMargin;

  TargetCanvas.Font.Assign(lvStrings.Font);
  TargetCanvas.Font.Color := clWindowText;
  TargetCanvas.Brush.Style := bsSolid;
  TargetCanvas.Brush.Color := clYellow;

  TextHeight := TargetCanvas.TextHeight(CellText);
  MatchLength := Length(FSearchString);
  UpperCellText := AnsiUpperCase(CellText);
  MatchPos := PosEx(FSearchString, UpperCellText, SkipLength + 1);

  while MatchPos > 0 do
  begin
    MatchText := Copy(CellText, MatchPos, MatchLength);
    HighlightPt.X := TextStartX + TargetCanvas.TextWidth(Copy(CellText, 1, MatchPos - 1));
    if HighlightPt.X >= CellRect.Right then Break;
    HighlightPt.Y := CellRect.Top + (CellRect.Height - TextHeight) div 2;
    TargetCanvas.TextOut(HighlightPt.X, HighlightPt.Y, MatchText);
    MatchPos := PosEx(FSearchString, UpperCellText, MatchPos + MatchLength);
  end;
end;

procedure TdlgStringsViewer.lvStringsBeforeItemErase(Sender: TBaseVirtualTree;
  TargetCanvas: TCanvas; Node: PVirtualNode; ItemRect: TRect;
  var ItemColor: TColor; var EraseAction: TItemEraseAction);
var
  Index: TStringInfo;
  Section: TImageSectionHeaderEx;
  PEImage: TRawPEImage;
begin
  if Integer(Node.Index) >= FFilter.Count then Exit;
  Index := FStringsData.List[FFilter[Node.Index]];
  case Index.DirIdx of
    IMAGE_DIRECTORY_ENTRY_RESOURCE: ItemColor := $CCEDDF;
    IMAGE_DIRECTORY_ENTRY_IMPORT: ItemColor := $FCEFD4;
    IMAGE_DIRECTORY_ENTRY_EXPORT: ItemColor := $F5D6A3;
  else
    PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
    if not PEImage.SectionAtIndex(Index.SectionIdx, Section) then Exit;
    if Section.Characteristics and IMAGE_SCN_MEM_EXECUTE <> 0 then
      ItemColor := $E9DEFF;
  end;
end;

procedure TdlgStringsViewer.lvStringsDblClick(Sender: TObject);
var
  Address: ULONG_PTR64;
begin
  Address := GetAddress;
  dlgRegionProps := TdlgRegionProps.Create(Application);
  dlgRegionProps.ShowPropertyAtAddr(Pointer(Address));
end;

procedure TdlgStringsViewer.lvStringsGetText(Sender: TBaseVirtualTree;
  Node: PVirtualNode; Column: TColumnIndex; TextType: TVSTTextType;
  var CellText: string);
var
  PEImage: TRawPEImage;
  Index: TStringInfo;
begin
  if Integer(Node.Index) >= FFilter.Count then Exit;
  Index := FStringsData.List[FFilter[Node.Index]];
  PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
  if Index.StringIdx >= PEImage.Strings.Count then Exit;
  case Column of
    0: CellText := '0x' + IntToHex(PEImage.Strings.List[Index.StringIdx].AddrVA, 1);
    1: CellText := PEImage.ImageName;
    2: CellText := GetSectionName(PEImage, Index);
    3: CellText := TypeString[PEImage.Strings.List[Index.StringIdx].Unicode];
    4: CellText := PEImage.Strings.List[Index.StringIdx].Data;
  end;
end;

procedure TdlgStringsViewer.lvStringsHeaderClick(Sender: TVTHeader;
  HitInfo: TVTHeaderHitInfo);
begin
  if lvStrings.Header.SortColumn = HitInfo.Column then
  begin
    if lvStrings.Header.SortDirection = sdAscending then
      lvStrings.Header.SortDirection := sdDescending
    else
      lvStrings.Header.SortDirection := sdAscending;
  end
  else
  begin
    lvStrings.Header.SortDirection := sdAscending;
    lvStrings.Header.SortColumn := HitInfo.Column;
  end;

  FStringsData.Sort(TComparer<TStringInfo>.Construct(
    function (const A, B: TStringInfo): Integer
    var
      AImage, BImage: TRawPEImage;
    begin
      Result := 0;
      AImage := RawScannerCore.Modules.Items[A.ModuleIdx];
      BImage := RawScannerCore.Modules.Items[B.ModuleIdx];
      case lvStrings.Header.SortColumn of
        0:
        begin
          if AImage.Strings[A.StringIdx].AddrVA > BImage.Strings[B.StringIdx].AddrVA then
            Result := 1
          else
            if AImage.Strings[A.StringIdx].AddrVA = BImage.Strings[B.StringIdx].AddrVA then
              Result := 0
            else
              Result := -1;
        end;
        1: Result := AnsiCompareStr(AImage.ImageName, BImage.ImageName);
        2: Result := AnsiCompareStr(GetSectionName(AImage, A), GetSectionName(BImage, B));
        3:
        begin
          if Byte(AImage.Strings[A.StringIdx].Unicode) > Byte(BImage.Strings[B.StringIdx].Unicode) then
            Result := 1
          else
            if Byte(AImage.Strings[A.StringIdx].Unicode) = Byte(BImage.Strings[B.StringIdx].Unicode) then
              Result := 0
            else
              Result := -1;
        end;
        4: Result := AnsiCompareStr(AImage.Strings[A.StringIdx].Data, BImage.Strings[B.StringIdx].Data);
      end;
      if lvStrings.Header.SortDirection = sdDescending then
        Result := -Result;
    end));

  RebuildFilter;
end;

procedure TdlgStringsViewer.mnuCopyAddressClick(Sender: TObject);
var
  E: TVTVirtualNodeEnumerator;
  PEImage: TRawPEImage;
  Index: TStringInfo;
begin
  E := lvStrings.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit;
  Index := FStringsData.List[FFilter[E.Current^.Index]];
  PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
  Clipboard.AsText := '0x' + IntToHex(PEImage.Strings.List[Index.StringIdx].AddrVA, 1);
end;

procedure TdlgStringsViewer.mnuCopyFunctionNameClick(Sender: TObject);
var
  E: TVTVirtualNodeEnumerator;
  PEImage: TRawPEImage;
  Index: TStringInfo;
begin
  E := lvStrings.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit;
  Index := FStringsData.List[FFilter[E.Current^.Index]];
  PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
  Clipboard.AsText := PEImage.Strings.List[Index.StringIdx].Data;
end;

procedure TdlgStringsViewer.mnuCopyLineClick(Sender: TObject);
var
  E: TVTVirtualNodeEnumerator;
  PEImage: TRawPEImage;
  Index: TStringInfo;
begin
  E := lvStrings.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit;
  Index := FStringsData.List[FFilter[E.Current^.Index]];
  PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
  with PEImage.Strings.List[Index.StringIdx] do
    Clipboard.AsText :=
      '0x' + IntToHex(AddrVA, 1) + #9 +
      PEImage.ImageName + #9 +
      GetSectionName(PEImage, Index) + #9 +
      TypeString[Unicode] + #9 +
      Data;
end;

procedure TdlgStringsViewer.mnuGotoAddressClick(Sender: TObject);
begin
  lvStringsDblClick(nil);
end;

procedure TdlgStringsViewer.mnuOpenInExplorerClick(Sender: TObject);
var
  E: TVTVirtualNodeEnumerator;
  PEImage: TRawPEImage;
  Index: TStringInfo;
begin
  E := lvStrings.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit;
  Index := FStringsData.List[FFilter[E.Current^.Index]];
  PEImage := RawScannerCore.Modules.Items[Index.ModuleIdx];
  OpenExplorerAndSelectFile(PEImage.ImagePath);
end;

procedure TdlgStringsViewer.mnuReferenceClick(Sender: TObject);
begin
  if dlgFindData = nil then
    dlgFindData := TdlgFindData.Create(Application);
  dlgFindData.StartSearch(IntToHex(GetAddress, 1), stStringRef);
end;

procedure TdlgStringsViewer.pmCopyPopup(Sender: TObject);
var
  Address: ULONG_PTR64;
begin
  Address := GetAddress;
  mnuReference.Visible := Address <> 0;
  if mnuReference.Visible then
    mnuReference.Caption := 'Search Reference to ' + IntToHex(Address, 1);
end;

procedure TdlgStringsViewer.ReloadWithStrings;
begin
  Settings.LoadStrings := True;
  try
    dlgProcessMM.acRefresh.Execute;
  finally
    Settings.LoadStrings := False;
  end;
end;

procedure TdlgStringsViewer.RebuildFilter;
begin
  UpdateFilter(BuildFilter(FSearchString, nil), True);
end;

procedure TdlgStringsViewer.ReloadNodes;
begin
  if FSearchString = '' then
    Caption := RootCaption
  else
    Caption := RootCaption + ' [' + FSearchString + ']';
  if Integer(lvStrings.RootNodeCount) = FFilter.Count then
  begin
    lvStrings.Invalidate;
    Exit;
  end;
  lvStrings.BeginUpdate;
  try
    lvStrings.Clear;
    lvStrings.RootNodeCount := FFilter.Count;
  finally
    lvStrings.EndUpdate;
  end;
end;

function TdlgStringsViewer.TryApplyFilter(const Value: string;
  NarrowCurrentFilter, ReloadAfterApply: Boolean): Boolean;
var
  NewFilter: TList<Integer>;
begin
  if NarrowCurrentFilter then
    NewFilter := BuildFilter(Value, FFilter)
  else
    NewFilter := BuildFilter(Value, nil);
  Result := NewFilter.Count > 0;
  if not Result then
  begin
    NewFilter.Free;
    Exit;
  end;
  FSearchString := Value;
  UpdateFilter(NewFilter, ReloadAfterApply);
end;

procedure TdlgStringsViewer.UpdateFilter(NewFilter: TList<Integer>;
  NeedReloadNodes: Boolean);
begin
  FFilter.Free;
  FFilter := NewFilter;
  if NeedReloadNodes then
    ReloadNodes;
end;

procedure TdlgStringsViewer.ShowStrings;
begin
  Show;
end;

end.
