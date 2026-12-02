////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : RawScanner.Types.pas
//  * Purpose   : Common Types for RawScanner Modules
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

unit RawScanner.Types;

interface

  {$I rawscanner.inc}

uses
  {$IFNDEF FPC}
  Windows,
  {$ENDIF}
  SysUtils,
  Generics.Collections;

const
  Space = ' ';
  Arrow = ' -> ';
  ReadError = 'Error reading %s at addr: 0x%.1x, code: %d, %s';
  ReadErrorIndex = 'Error reading %s[I] at addr: 0x%.1x, code: %d, %s';

const
  IMAGE_REL_BASED_ABSOLUTE = 0;
  IMAGE_REL_BASED_HIGH = 1;
  IMAGE_REL_BASED_LOW = 2;
  IMAGE_REL_BASED_HIGHLOW = 3;
  IMAGE_REL_BASED_HIGHADJ = 4;
  IMAGE_REL_BASED_MIPS_JMPADDR = 5;
  IMAGE_REL_BASED_SECTION = 6;
  IMAGE_REL_BASED_REL32 = 7;
  IMAGE_REL_BASED_MIPS_JMPADDR16 = 8;
  IMAGE_REL_BASED_IA64_IMM64 = 9;
  IMAGE_REL_BASED_DIR64 = 10;
  IMAGE_REL_BASED_HIGH3ADJ = 11;

type
  TProgressEvent = procedure(const Step: string; APecent: Integer) of object;

  THookType = (htImport, htDelayedImport, htExport, htCode);
  THookTypes = set of THookType;

  PULONG_PTR64 = ^ULONG_PTR64;
  ULONG_PTR64 = UInt64;

  TModuleData = record
    ImageBase: ULONG_PTR64;
    Is64Image,
    IsDll,
    IsBaseValid,
    IsILCoreImage,
    IsRedirected: Boolean;
    ImagePath: string;
    function IsEmpty: Boolean;
  end;
  TModuleList = TList<TModuleData>;

  UNICODE_STRING32 = record
    Length, MaximumLength: Word;
    Buffer: Cardinal;
  end;

  UNICODE_STRING64 = record
    Length, MaximumLength: Word;
    Buffer: ULONG_PTR64;
  end;

  TMemoryBasicInformation64 = record
    BaseAddress : ULONG_PTR64;
    AllocationBase : ULONG_PTR64;
    AllocationProtect : DWORD;
    RegionSize : ULONG_PTR64;
    State : DWORD;
    Protect : DWORD;
    Type_9 : DWORD;
  end;

  TInt64IntRec = record
    case Integer of
      0: (Lo, Hi: Integer);
      1: (Value: Int64);
      2: (Rec: Int64Rec);
  end;

  TSectionData = record
    Index: Integer;
    StartRVA, Size: DWORD;
    Read, Write, Execute: Boolean;
  end;

  TSectionParams = record
    AddressVA: ULONG_PTR64;
    AddressRaw: DWORD;
    DisplayName: string;
    SizeOfRawData: DWORD;
    IsExecutable: Boolean;
  end;

  // The implementations for PE and ELF are different, so we work through an abstraction
  // [ru] для PE и ELF реализации разные, поэтому работаем через абстракцию
  TAbstractImageGate = class
  private
    FModuleIndex: Integer;
  public
    function IsObjectFile: Boolean; virtual; abstract;
    function GetIs64Image: Boolean; virtual; abstract;
    function GetSectionData(RvaAddr: DWORD; var Data: TSectionData): Boolean; virtual; abstract;
    function NumberOfSymbols: Integer; virtual; abstract;
    function SectionAtIndex(AIndex: Integer; out ASection: TSectionParams): Boolean; virtual; abstract;
    function SectionAtName(const AName: string; out ASection: TSectionParams): Boolean; virtual; abstract;
    function PointerToSymbolTable: ULONG_PTR64; virtual; abstract;
    function RawToVa(RawAddr: DWORD): ULONG_PTR64; virtual; abstract;
    function Rebase(Value: ULONG_PTR64): ULONG_PTR64; virtual; abstract;
    function RestoreBase(Value: ULONG_PTR64): ULONG_PTR64; virtual; abstract;
    function RvaToRaw(RvaAddr: DWORD): DWORD; virtual; abstract;
    function RvaToVa(RvaAddr: DWORD): ULONG_PTR64; virtual; abstract;
    function VaToRaw(VaAddr: ULONG_PTR64): DWORD; virtual; abstract;
    function VaToRva(VaAddr: ULONG_PTR64): DWORD; virtual; abstract;
    property ModuleIndex: Integer read FModuleIndex write FModuleIndex;
  end;

implementation

{ TModuleData }

function TModuleData.IsEmpty: Boolean;
begin
  Result := Self.ImageBase = 0;
end;

end.
