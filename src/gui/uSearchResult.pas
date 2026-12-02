////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uSearchResult.pas
//  * Purpose   : Dialog with search results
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

unit uSearchResult;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants,
  System.Classes, Vcl.Graphics, Vcl.Controls, Vcl.Forms, Vcl.Dialogs,
  Vcl.ComCtrls, Vcl.Menus, Generics.Collections, Generics.Defaults,
  System.Actions, Vcl.ActnList,

  VirtualTrees,
  VirtualTrees.BaseTree,
  VirtualTrees.Types,

  MemoryMap.Core,
  MemoryMap.RegionData,

  RawScanner.SymbolStorage,

  uBaseForm,
  uSearchEngine,
  uDumpDisplayUtils;

const
  stSearchTypeHintCaptions: array [TSearchType] of string = (
    'Ansi', 'Wide', 'HexBuf',
    'Hex8', 'Hex16', 'Hex32', 'Hex64',
    'Int8', 'Int16', 'Int32', 'Int64',
    'UInt8', 'UInt16', 'UInt32', 'UInt64',
    'Single', 'Double', 'Address', 'String', 'Mask');

type
  TMatchRow = record
    AddrVA: ULONG_PTR;
    RegionFilter: TFilters;
    RegionType: TRegionType;
    Contain: TContainItemType;
    MBI: TMemoryBasicInformation;
    Details, Section, DebugHint: string;
    Invalid: Boolean;
  end;
  TMatchRows = class(TList<TMatchRow>);

  TSearchView = class(TVirtualStringTree)
  strict private
    FIndex: Integer;
    FRows: TMatchRows;
    FSession: TSearchSession;
    FSessionPosition: Integer;
  protected
    function DoMouseWheel(Shift: TShiftState; WheelDelta: Integer;
      MousePos: TPoint): Boolean; override;
    procedure SaveToFile(const FilePath: string);
    property PageIndex: Integer read FIndex write FIndex;
    property Rows: TMatchRows read FRows;
    property Session: TSearchSession read FSession write FSession;
    property SessionPosition: Integer read FSessionPosition write FSessionPosition;
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
  end;

  TdlgSearchResult = class(TBaseAppForm)
    PageControl: TPageControl;
    pmViewer: TPopupMenu;
    mnuOpen: TMenuItem;
    N1: TMenuItem;
    mnuClose: TMenuItem;
    CloseAllButThis1: TMenuItem;
    ActionList1: TActionList;
    acCopyAddr: TAction;
    acClose: TAction;
    acCloseAll: TAction;
    acCloseLeft: TAction;
    acCloseRight: TAction;
    acCloseAllButThis: TAction;
    acOpen: TAction;
    mnuCopyAddress: TMenuItem;
    CloseAllButThis2: TMenuItem;
    CloseAlltotheLeft1: TMenuItem;
    CloseAlltotheRight1: TMenuItem;
    mnuCloseAll: TMenuItem;
    pmPage: TPopupMenu;
    MenuItem4: TMenuItem;
    MenuItem5: TMenuItem;
    MenuItem6: TMenuItem;
    MenuItem7: TMenuItem;
    MenuItem8: TMenuItem;
    MenuItem9: TMenuItem;
    N2: TMenuItem;
    N3: TMenuItem;
    acOpenInExplorer: TAction;
    N4: TMenuItem;
    OpenInExplorer1: TMenuItem;
    acCopyLine: TAction;
    mnuCopyLine: TMenuItem;
    StatusBar: TStatusBar;
    acSaveToFile: TAction;
    SaveToFile1: TMenuItem;
    SaveDialog: TSaveDialog;
    acNextPart: TAction;
    acPreviousPart: TAction;
    Next1: TMenuItem;
    N5: TMenuItem;
    acKeepChanges: TAction;
    mnuKeepChangedInNewTab: TMenuItem;
    N6: TMenuItem;
    acKeepUnchanged: TAction;
    acUpdatePrevious: TAction;
    mnuKeepUnchangedInNewTab: TMenuItem;
    mnuMarkChangedInThisTab: TMenuItem;
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure acOpenUpdate(Sender: TObject);
    procedure acOpenExecute(Sender: TObject);
    procedure acCopyAddrExecute(Sender: TObject);
    procedure acCloseExecute(Sender: TObject);
    procedure acCloseAllExecute(Sender: TObject);
    procedure acCloseLeftExecute(Sender: TObject);
    procedure acCloseRightExecute(Sender: TObject);
    procedure acCloseAllButThisExecute(Sender: TObject);
    procedure acCloseAllButThisUpdate(Sender: TObject);
    procedure acCloseRightUpdate(Sender: TObject);
    procedure acCloseLeftUpdate(Sender: TObject);
    procedure acOpenInExplorerUpdate(Sender: TObject);
    procedure acOpenInExplorerExecute(Sender: TObject);
    procedure acCopyLineExecute(Sender: TObject);
    procedure acSaveToFileExecute(Sender: TObject);
    procedure PageControlChange(Sender: TObject);
    procedure FormAfterMonitorDpiChanged(Sender: TObject; OldDPI,
      NewDPI: Integer);
    procedure acCloseUpdate(Sender: TObject);
    procedure acNextPartExecute(Sender: TObject);
    procedure acPreviousPartExecute(Sender: TObject);
    procedure acPreviousPartUpdate(Sender: TObject);
    procedure acNextPartUpdate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure acKeepChangesExecute(Sender: TObject);
    procedure acKeepChangesUpdate(Sender: TObject);
    procedure acKeepUnchangedExecute(Sender: TObject);
    procedure acUpdatePreviousExecute(Sender: TObject);
    procedure PageControlDrawTab(Control: TCustomTabControl; TabIndex: Integer;
      const Rect: TRect; Active: Boolean);
  protected
    function AddSearchView(const ACaption: string): TSearchView;
    function CanClosePage: Boolean;
    function GetSelectedIndex: Integer;
    function GetActiveView: TSearchView;
    procedure FillSearchView(AView: TSearchView; ASession: TSearchSession);
    procedure OnBeforeItemErase(Sender: TBaseVirtualTree;
      TargetCanvas: TCanvas; Node: PVirtualNode; ItemRect: TRect;
      var ItemColor: TColor; var EraseAction: TItemEraseAction);
    procedure OnDblClick(Sender: TObject);
    procedure OnGetText(Sender: TBaseVirtualTree; Node: PVirtualNode;
      Column: TColumnIndex; TextType: TVSTTextType; var CellText: string);
    procedure OnHeaderClick(Sender: TVTHeader;
      HitInfo: TVTHeaderHitInfo);
    procedure RetrySearch(Mode: TSessionMode);
    procedure UpdateSearchSession(ASession: TSearchSession);
    procedure UpdateStatus;
  public
    function GetSearchView(ASession: TSearchSession): TSearchView;
    procedure FillSearchSession(ASession: TSearchSession);
  end;

var
  dlgSearchResult: TdlgSearchResult;

implementation

uses
  Math,
  Clipbrd,
  uDisplayUtils,
  uSettings,
  uUtils,
  uRegionProperties,
  uFindData;

const
  FilterString: array [TFilters] of string = (
    'None',
    'Image',
    'Private',
    'Shareable',
    'Mapped',
    'Heap',
    'Thread',
    'System',
    'Free',
    'Not None'
  );

{$R *.dfm}

{ TSearchView }

constructor TSearchView.Create(AOwner: TComponent);
begin
  inherited;
  FRows := TMatchRows.Create;
end;

destructor TSearchView.Destroy;
var
  Idx: Integer;
begin
  if not Application.Terminated then
  begin
    Idx := Session.Index;
    if Idx >= 0 then
      SearchSnapshots.Delete(Idx);
    if dlgFindData <> nil then
      dlgFindData.UpdateSearchScope;
  end;
  FRows.Free;
  inherited;
end;

function TSearchView.DoMouseWheel(Shift: TShiftState; WheelDelta: Integer;
  MousePos: TPoint): Boolean;
begin
  Result := ssCtrl in Shift;
  if not Result then Exit;
  if WheelDelta < 0 then
  begin
    dlgSearchResult.acNextPart.Update;
    if dlgSearchResult.acNextPart.Enabled then
      dlgSearchResult.acNextPart.Execute;
  end;
  if WheelDelta > 0 then
  begin
    dlgSearchResult.acPreviousPart.Update;
    if dlgSearchResult.acPreviousPart.Enabled then
      dlgSearchResult.acPreviousPart.Execute;
  end;
end;

procedure TSearchView.SaveToFile(const FilePath: string);
var
  I: TMatchRow;
  S: TStringList;
  FormatTemplate: string;
begin
  S := TStringList.Create;
  try
    if MemoryMapCore.Process64 then
      FormatTemplate := '%.16X'#9'%s'#9'%s'#9'%s'#9'%s'#9'%s'
    else
      FormatTemplate := '%.8X'#9'%s'#9'%s'#9'%s'#9'%s'#9'%s';
    for I in FRows do
    begin
      S.Add(Format(FormatTemplate, [
        I.AddrVA, ExtractRegionTypeString(I.MBI), FilterString[I.RegionFilter],
        ExtractAccessString(I.MBI.Protect), I.Details + I.DebugHint, I.Section]));
    end;
    S.SaveToFile(FilePath);
  finally
    S.Free;
  end;
end;

{ TdlgSearchResult }

procedure TdlgSearchResult.acCloseAllButThisExecute(Sender: TObject);
begin
  for var I := 0 to PageControl.ActivePageIndex - 1 do
    PageControl.Pages[0].Free;
  for var I := PageControl.PageCount - 1 downto 1 do
    PageControl.Pages[I].Free;
end;

procedure TdlgSearchResult.acCloseAllButThisUpdate(Sender: TObject);
begin
  TAction(Sender).Enabled := CanClosePage and (PageControl.PageCount > 1);
end;

procedure TdlgSearchResult.acCloseAllExecute(Sender: TObject);
begin
  for var I := PageControl.PageCount - 1 downto 0 do
    PageControl.Pages[I].Free;
  Close;
end;

procedure TdlgSearchResult.acCloseExecute(Sender: TObject);
begin
  PageControl.ActivePage.Free;
  if PageControl.PageCount = 0 then
    Close;
end;

procedure TdlgSearchResult.acCloseLeftExecute(Sender: TObject);
begin
  for var I := 0 to PageControl.ActivePageIndex - 1 do
    PageControl.Pages[0].Free;
  PageControl.ActivePageIndex := 0;
end;

procedure TdlgSearchResult.acCloseLeftUpdate(Sender: TObject);
begin
  TAction(Sender).Enabled := CanClosePage and (PageControl.ActivePageIndex > 0);
end;

procedure TdlgSearchResult.acCloseRightExecute(Sender: TObject);
var
  Idx: Integer;
begin
  Idx := PageControl.ActivePageIndex;
  for var I := PageControl.PageCount - 1 downto Idx + 1 do
    PageControl.Pages[I].Free;
  PageControl.ActivePageIndex := Idx;
end;

procedure TdlgSearchResult.acCloseRightUpdate(Sender: TObject);
begin
  TAction(Sender).Enabled := CanClosePage and
    (PageControl.ActivePageIndex < PageControl.PageCount - 1);
end;

procedure TdlgSearchResult.acCloseUpdate(Sender: TObject);
begin
  TAction(Sender).Enabled := CanClosePage;
end;

procedure TdlgSearchResult.acCopyAddrExecute(Sender: TObject);
var
  Idx: Integer;
begin
  Idx := GetSelectedIndex;
  if Idx < 0 then Exit;
  Clipboard.AsText := IntToHex(GetActiveView.Rows.List[Idx].AddrVA);
end;

procedure TdlgSearchResult.acCopyLineExecute(Sender: TObject);
var
  Idx: Integer;
begin
  Idx := GetSelectedIndex;
  if Idx < 0 then Exit;
  with GetActiveView.Rows.List[Idx] do
    Clipboard.AsText :=
      IntToHex(AddrVA) + #9 +
      ExtractRegionTypeString(MBI) + #9 +
      FilterString[RegionFilter] + #9 +
      ExtractAccessString(MBI.Protect) + #9 +
      Details + DebugHint + #9 + Section;
end;

procedure TdlgSearchResult.acKeepChangesExecute(Sender: TObject);
begin
  RetrySearch(smKeepChanged);
end;

procedure TdlgSearchResult.acKeepChangesUpdate(Sender: TObject);
begin
  acKeepChanges.Enabled := GetActiveView.Session.Mode <> smKeepChanged;
end;

procedure TdlgSearchResult.acKeepUnchangedExecute(Sender: TObject);
begin
  RetrySearch(smKeepUnchanged);
end;

procedure TdlgSearchResult.acNextPartExecute(Sender: TObject);
begin
  GetActiveView.SessionPosition := GetActiveView.SessionPosition +
    Settings.SearchLimit;
  FillSearchView(GetActiveView, GetActiveView.Session);
end;

procedure TdlgSearchResult.acNextPartUpdate(Sender: TObject);
begin
  acNextPart.Enabled :=
    GetActiveView.Session.Count -
    GetActiveView.SessionPosition > Settings.SearchLimit;
end;

procedure TdlgSearchResult.acOpenExecute(Sender: TObject);
begin
  OnDblClick(GetActiveView);
end;

procedure TdlgSearchResult.acOpenInExplorerExecute(Sender: TObject);
begin
  OpenExplorerAndSelectFile(GetActiveView.Rows[GetSelectedIndex].Details);
end;

procedure TdlgSearchResult.acOpenInExplorerUpdate(Sender: TObject);
var
  Idx: Integer;
  APath: string;
begin
  Idx := GetSelectedIndex;
  if Idx >= 0 then
  begin
    APath := GetActiveView.Rows[Idx].Details;
    TAction(Sender).Enabled := FileExists(APath);
  end
  else
    TAction(Sender).Enabled := False;
end;

procedure TdlgSearchResult.acOpenUpdate(Sender: TObject);
begin
  TAction(Sender).Enabled := GetSelectedIndex >= 0;
end;

procedure TdlgSearchResult.acPreviousPartExecute(Sender: TObject);
begin
  GetActiveView.SessionPosition :=
    Max(0, GetActiveView.SessionPosition - Settings.SearchLimit);
  FillSearchView(GetActiveView, GetActiveView.Session);
end;

procedure TdlgSearchResult.acPreviousPartUpdate(Sender: TObject);
begin
  acPreviousPart.Enabled := GetActiveView.SessionPosition > 0;
end;

procedure TdlgSearchResult.acSaveToFileExecute(Sender: TObject);
begin
  if SaveDialog.Execute then
    GetActiveView.SaveToFile(SaveDialog.FileName);
end;

procedure TdlgSearchResult.acUpdatePreviousExecute(Sender: TObject);
begin
  RetrySearch(smUpdatePrevious);
end;

function TdlgSearchResult.AddSearchView(const ACaption: string): TSearchView;

  procedure AddColumn(const AText: string; AWidth: Integer);
  var
    AColumn: TVirtualTreeColumn;
  begin
    AColumn := Result.Header.Columns.Add;
    AColumn.Text := AText;
    AColumn.Width := AWidth;
  end;

  function ToDpi(Value: Integer): Integer;
  begin
    Result := MulDiv(Value, FCurrentPPI, USER_DEFAULT_SCREEN_DPI);
  end;

var
  APage: TTabSheet;
  NewCaption: string;
begin
  NewCaption := ACaption;
  if Length(NewCaption) > 24  then
    NewCaption := Copy(ACaption, 1, 24) + '...';
  APage := TTabSheet.Create(PageControl);
  APage.PageControl := PageControl;
  APage.Caption := ACaption;
  APage.PopupMenu := pmViewer;
  Result := TSearchView.Create(APage);
  Result.Parent := APage;
  APage.Tag := NativeInt(Result);
  Result.Align := alClient;
  Result.EmptyListMessage := 'No data...';
  AddColumn('Address', ToDpi(110));
  AddColumn('MBI Type', ToDpi(70));
  AddColumn('Region Type', ToDpi(90));
  AddColumn('Access', ToDpi(60));
  AddColumn('Details', ToDpi(420));
  AddColumn('Section', ToDpi(70));
  Result.Header.Height := ToDpi(18);
  Result.Header.SortColumn := 0;
  Result.Header.AutoSizeIndex := 4;
  Result.Header.Options :=
    [hoAutoResize, hoColumnResize, hoDrag, hoShowSortGlyphs,
    hoVisible, hoHeaderClickAutoSort];
  Result.TreeOptions.PaintOptions := [toHideFocusRect, toShowButtons,
    toShowDropmark, toShowRoot, toShowVertGridLines, toThemeAware,
    toUseBlendedImages, toUseBlendedSelection, toUseExplorerTheme];
  Result.TreeOptions.SelectionOptions := [toFullRowSelect];
  Result.PopupMenu := pmViewer;
  Result.OnBeforeItemErase := OnBeforeItemErase;
  Result.OnDblClick := OnDblClick;
  Result.OnGetText := OnGetText;
  Result.OnHeaderClick := OnHeaderClick;
  PageControl.ActivePage := APage;
end;

function TdlgSearchResult.CanClosePage: Boolean;
begin
  Result := not SearchSnapshots.Locked;
end;

procedure TdlgSearchResult.FillSearchSession(ASession: TSearchSession);
var
  View: TSearchView;
  Pfx: string;
begin
  if ASession.Mode = smUpdatePrevious then
  begin
    UpdateSearchSession(ASession);
    Exit;
  end;
  View := GetSearchView(ASession);
  if View = nil then
  begin
    case ASession.Mode of
      smSubSearch: Pfx := 'SubSearch -> ';
      smKeepUnchanged: Pfx := 'Unchanged -> ';
      smKeepChanged: Pfx := 'Changed -> ';
    else
      Pfx := '';
    end;
    View := AddSearchView(Format('%s%s: "%s" (%.0n)', [
      Pfx, stSearchTypeHintCaptions[ASession.SearchType],
      ASession.SearchPattern,
      ASession.Count * 1.0], TFormatSettings.Create('en-US')));
    View.PageIndex := PageControl.PageCount - 1;
  end;
  FillSearchView(View, ASession);
end;

procedure TdlgSearchResult.FillSearchView(AView: TSearchView;
  ASession: TSearchSession);
var
  MatchItem: TMatchItem;
  MatchRow: TMatchRow;
  I: Integer;
  AddrInfo: TAddrInfo;
begin
  AView.BeginUpdate;
  try
    AView.Rows.Clear;
    MatchRow := Default(TMatchRow);
    AView.Session := ASession;
    for I := AView.SessionPosition to Min(AView.SessionPosition +
      Settings.SearchLimit, ASession.Count) - 1 do
    begin
      MatchItem := ASession[I];
      MatchRow.AddrVA := MatchItem.AddrVA;
      MatchRow.MBI := ASession.PageList[MatchItem.MbiIndex].MBI;
      if CollectAddrInfo(Pointer(MatchRow.AddrVA), AddrInfo) then
      begin
        MatchRow.RegionFilter := AddrInfo.RegionFilter;
        MatchRow.RegionType := AddrInfo.RegionType;
        MatchRow.Details := AddrInfo.Area;
        if MatchRow.Details = '' then
          MatchRow.Details := AddrInfo.MappedFilePath;
        if AddrInfo.DirectoryName = '' then
          MatchRow.Section := AddrInfo.SectionName
        else
          MatchRow.Section := Format('%s (%s)', [AddrInfo.SectionName, AddrInfo.DirectoryName]);
        if AddrInfo.FuncName <> '' then
        begin
          if AddrInfo.FuncOffset = 0 then
            MatchRow.DebugHint := Format(' (%s)', [AddrInfo.FuncName])
          else
            MatchRow.DebugHint := Format(' (%s+0x%X)', [AddrInfo.FuncName, AddrInfo.FuncOffset]);
        end;
      end;
      AView.Rows.Add(MatchRow);
    end;
    AView.RootNodeCount := AView.Rows.Count;
  finally
    AView.EndUpdate;
  end;
  AView.Header.Height := MulDiv(18, FCurrentPPI, USER_DEFAULT_SCREEN_DPI);
  PageControl.ActivePageIndex := AView.PageIndex;
  Show;
  UpdateStatus;
end;

procedure TdlgSearchResult.FormAfterMonitorDpiChanged(Sender: TObject; OldDPI,
  NewDPI: Integer);
var
  I: Integer;
begin
  for I := 0 to PageControl.PageCount - 1 do
    FixVirtualStringTreeDpiBug(PageControl.Pages[I].Controls[0] as TSearchView);
end;

procedure TdlgSearchResult.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  if PageControl.PageCount = 0 then
    Action := TCloseAction.caFree
  else
    Action := TCloseAction.caHide;
end;

procedure TdlgSearchResult.FormDestroy(Sender: TObject);
begin
  inherited;
  dlgSearchResult := nil;
end;

function TdlgSearchResult.GetActiveView: TSearchView;
begin
  Result := PageControl.ActivePage.Controls[0] as TSearchView;
end;

function TdlgSearchResult.GetSearchView(ASession: TSearchSession): TSearchView;
var
  I: Integer;
  View: TSearchView;
begin
  for I := 0 to PageControl.PageCount - 1 do
  begin
    View := PageControl.Pages[I].Controls[0] as TSearchView;
    View.PageIndex := I;
    if View.Session = ASession then
      Exit(View);
  end;
  Result := nil;
end;

function TdlgSearchResult.GetSelectedIndex: Integer;
var
  E: TVTVirtualNodeEnumerator;
begin
  E := GetActiveView.SelectedNodes.GetEnumerator;
  if not E.MoveNext then Exit(-1);
  Result := E.Current^.Index;
end;

procedure TdlgSearchResult.OnBeforeItemErase(Sender: TBaseVirtualTree;
  TargetCanvas: TCanvas; Node: PVirtualNode; ItemRect: TRect;
  var ItemColor: TColor; var EraseAction: TItemEraseAction);
begin
  if not Settings.ShowColors then Exit;
  if TSearchView(Sender).Rows.List[Node.Index].Invalid then
  begin
    ItemColor := $666EFF;
    Exit;
  end;
  case TSearchView(Sender).Rows.List[Node.Index].RegionFilter of
    fiImage: ItemColor := Settings.ImageColor;
    fiPrivate: ItemColor := Settings.PrivateColor;
    fiShareable: ItemColor := Settings.SharedColor;
    fiMapped: ItemColor := Settings.MappedColor;
    fiHeap: ItemColor := Settings.HeapColor;
    fiThread: ItemColor := Settings.ThreadColor;
    fiSystem: ItemColor := Settings.SystemColor;
  else
    ItemColor := clWindow;
  end;
end;

procedure TdlgSearchResult.OnDblClick(Sender: TObject);
var
  Idx: Integer;
begin
  Idx := GetSelectedIndex;
  if Idx < 0 then Exit;
  dlgRegionProps := TdlgRegionProps.Create(Application);
  dlgRegionProps.ShowPropertyAtAddr(
    Pointer(TSearchView(Sender).Rows.List[Idx].AddrVA));
end;

procedure TdlgSearchResult.OnGetText(Sender: TBaseVirtualTree;
  Node: PVirtualNode; Column: TColumnIndex; TextType: TVSTTextType;
  var CellText: string);
begin
  case Column of
    0: CellText :=
      IntToHex(TSearchView(Sender).Rows.List[Node.Index].AddrVA,
        IfThen(MemoryMapCore.Process64, 8, 4));
    1: CellText := ExtractRegionTypeString(TSearchView(Sender).Rows.List[Node.Index].MBI);
    2: CellText := FilterString[TSearchView(Sender).Rows.List[Node.Index].RegionFilter];
    3: CellText := ExtractAccessString(TSearchView(Sender).Rows.List[Node.Index].MBI.Protect);
    4:
    begin
      with TSearchView(Sender).Rows.List[Node.Index] do
        CellText := Format('%s%s', [Details, DebugHint]);
    end;
    5: CellText := TSearchView(Sender).Rows.List[Node.Index].Section;
  end;
end;

procedure TdlgSearchResult.OnHeaderClick(Sender: TVTHeader;
  HitInfo: TVTHeaderHitInfo);
var
  Header: TVTHeader;
begin
  Header := TVTHeader(Sender);
  TSearchView(Header.Treeview).Rows.Sort(TComparer<TMatchRow>.Construct(
    function (const A, B: TMatchRow): Integer
    begin
      Result := 0;
      case Header.SortColumn of
        0:
        begin
          if A.AddrVA > B.AddrVA then
            Result := 1
          else
            if A.AddrVA = B.AddrVA then
              Result := 0
            else
              Result := -1;
        end;
        1: Result := AnsiCompareStr(ExtractRegionTypeString(A.MBI),
          ExtractRegionTypeString(B.MBI));
        2: Result := AnsiCompareStr(FilterString[A.RegionFilter],
          FilterString[B.RegionFilter]);
        3: Result := AnsiCompareStr(ExtractAccessString(A.MBI.Protect),
          ExtractAccessString(B.MBI.Protect));
        4: Result := AnsiCompareStr(Format('%s%s', [A.Details, A.DebugHint]),
          Format('%s%s', [B.Details, B.DebugHint]));
        5: Result := AnsiCompareStr(A.Section, B.Section);
      end;
      if Header.SortDirection = sdDescending then
        Result := -Result;
    end));
end;

procedure TdlgSearchResult.PageControlChange(Sender: TObject);
begin
  UpdateStatus;
end;

procedure TdlgSearchResult.PageControlDrawTab(Control: TCustomTabControl;
  TabIndex: Integer; const Rect: TRect; Active: Boolean);
var
  TabCanvas: TCanvas;
  TextArea, LineArea: TRect;
  TabCaption: string;
begin
  TabCanvas := Control.Canvas;

  if Active then
    TabCanvas.Brush.Color := clWindow
  else
    TabCanvas.Brush.Color := clBtnFace;
  TabCanvas.FillRect(Rect);

  TabCanvas.Font.Assign(PageControl.Font);
  TabCanvas.Font.Color := clWindowText;
  TabCanvas.Brush.Style := bsClear;
  TextArea := Rect;
  TabCaption := PageControl.Pages[TabIndex].Caption;
  TabCanvas.TextRect(TextArea, TabCaption,
    [tfCenter, tfVerticalCenter, tfSingleLine]);

  if Active then
  begin
    LineArea := Rect;
    LineArea.Bottom := LineArea.Top +
      IfThen(FCurrentPPI = USER_DEFAULT_SCREEN_DPI, 1, 0) +
      MulDiv(3, FCurrentPPI, USER_DEFAULT_SCREEN_DPI);
    TabCanvas.Brush.Style := bsSolid;
    TabCanvas.Brush.Color := $C06700;
    TabCanvas.FillRect(LineArea);
  end;
end;

procedure TdlgSearchResult.RetrySearch(Mode: TSessionMode);
begin
  if dlgFindData = nil then
    dlgFindData := TdlgFindData.Create(Application);
  dlgFindData.SearchChangesInSession(GetActiveView.Session, Mode);
end;

procedure TdlgSearchResult.UpdateSearchSession(ASession: TSearchSession);
var
  View: TSearchView;
  ValidDict: TDictionary<ULONG_PTR, Boolean>;
  I: Integer;
begin
  View := GetSearchView(ASession.ParentSession);
  if View = nil then
  begin
    SearchSnapshots.Delete(ASession.Index);
    Exit;
  end;
  ValidDict := TDictionary<ULONG_PTR, Boolean>.Create;
  try
    for I := 0 to ASession.Count - 1 do
      ValidDict.Add(ASession[I].AddrVA, True);
    for I := 0 to View.Rows.Count - 1 do
      View.Rows.List[I].Invalid := not ValidDict.ContainsKey(View.Rows.List[I].AddrVA);
    View.Invalidate;
    SearchSnapshots.Delete(ASession.Index);
  finally
    ValidDict.Free;
  end;
end;

procedure TdlgSearchResult.UpdateStatus;
begin
  StatusBar.Height := MulDiv(19, FCurrentPPI, USER_DEFAULT_SCREEN_DPI);
  StatusBar.Panels[0].Text := ' Found: ' + IntToStr(GetActiveView.Session.Count);
  if GetActiveView.Session.Count <= Settings.SearchLimit then
    StatusBar.Panels[1].Text := ''
  else
    StatusBar.Panels[1].Text := Format('Diapasone: %d..%d', [
      GetActiveView.SessionPosition,
      GetActiveView.SessionPosition + Integer(GetActiveView.RootNodeCount) - 1]);
  if Visible then
    ActiveControl := GetActiveView;
end;

end.
