object dlgFindData: TdlgFindData
  Left = 0
  Top = 0
  Margins.Left = 5
  Margins.Top = 5
  Margins.Right = 5
  Margins.Bottom = 5
  BorderIcons = [biSystemMenu]
  Caption = 'Process Memory Map - Search Data'
  ClientHeight = 170
  ClientWidth = 813
  Color = clBtnFace
  Constraints.MaxHeight = 226
  Constraints.MinHeight = 226
  Constraints.MinWidth = 835
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -17
  Font.Name = 'Tahoma'
  Font.Style = []
  Position = poMainFormCenter
  OnClose = FormClose
  OnCloseQuery = FormCloseQuery
  OnCreate = FormCreate
  OnDestroy = FormDestroy
  OnShow = FormShow
  PixelsPerInch = 144
  DesignSize = (
    813
    170)
  TextHeight = 21
  object Label1: TLabel
    Left = 24
    Top = 12
    Width = 42
    Height = 21
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Caption = 'Type:'
  end
  object Label2: TLabel
    Left = 24
    Top = 53
    Width = 39
    Height = 21
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Caption = 'Text:'
  end
  object btnHelp: TSpeedButton
    Left = 776
    Top = 45
    Width = 29
    Height = 29
    Anchors = [akTop, akRight]
    Caption = '?'
    OnClick = btnHelpClick
    ExplicitLeft = 694
  end
  object Label3: TLabel
    Left = 24
    Top = 129
    Width = 104
    Height = 21
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Caption = 'Search scope:'
  end
  object btnCancel: TButton
    Left = 690
    Top = 122
    Width = 113
    Height = 38
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Anchors = [akTop, akRight]
    Cancel = True
    Caption = 'Cancel'
    TabOrder = 0
    OnClick = btnCancelClick
  end
  object btnSearch: TButton
    Left = 570
    Top = 123
    Width = 112
    Height = 38
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Anchors = [akTop, akRight]
    Caption = 'Search'
    Default = True
    TabOrder = 1
    OnClick = btnSearchClick
  end
  object cbSearchInputType: TComboBox
    Left = 72
    Top = 8
    Width = 731
    Height = 29
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Style = csDropDownList
    Anchors = [akLeft, akTop, akRight]
    TabOrder = 2
    OnChange = cbSearchInputTypeChange
  end
  object cbSearchText: TComboBox
    Left = 72
    Top = 47
    Width = 696
    Height = 29
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Anchors = [akLeft, akTop, akRight]
    TabOrder = 3
    TextHint = 'Enter search pattern...'
    OnChange = cbSearchInputTypeChange
  end
  object pnProgress: TPanel
    Left = 24
    Top = 91
    Width = 779
    Height = 25
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Anchors = [akLeft, akTop, akRight]
    BevelOuter = bvNone
    TabOrder = 4
  end
  object cbSearchScope: TComboBox
    Left = 138
    Top = 126
    Width = 367
    Height = 29
    Margins.Left = 5
    Margins.Top = 5
    Margins.Right = 5
    Margins.Bottom = 5
    Style = csDropDownList
    Anchors = [akLeft, akTop, akRight]
    ItemIndex = 0
    TabOrder = 5
    Text = 'Readable pages'
    Items.Strings = (
      'Readable pages'
      'Read/Write pages'
      'Executable or image pages')
  end
end
