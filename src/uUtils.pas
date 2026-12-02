////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : uUtils.pas
//  * Purpose   : Miscellaneous utility routines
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

unit uUtils;

interface

uses
  Winapi.Windows,
  Winapi.Messages,
  System.SysUtils,
  Winapi.ShellAPI,
  SHDocVw,
  Winapi.TlHelp32,
  Winapi.CommCtrl,
  System.Classes,
  System.JSON,
  System.DateUtils,
  VirtualTrees,
  VirtualTrees.Types,
  Generics.Collections,
  MemoryMap.Core,
  RawScanner.Core,
  RawScanner.Image.Pe,
  RawScanner.SymbolStorage,
  RawScanner.Pdb;

type
  TMemoryDump = array of Byte;

  function CheckIsAdmin: Boolean;
  function LaunchExecutable(const FilePath, Param: string;
    const Verb: string = 'open'): THandle;
  function RestartAsAdmin: Boolean;
  function Run64App(const FilePath, Param: string): THandle;
  function SetDebugPriv: Boolean;
  function GetProcessFullPath(APid: Cardinal): string;
  function GetProcessIco(APid: Cardinal): HICON;
  procedure ConcatenateStrings(var A: string; const B: string);
  function SizeToStr(Value: NativeUInt): string;
  function SizeToStr2(Value: NativeUInt): string;
  function SizeToStr3(Value: Int64): string;
  function UInt64ToStr(Value: NativeUInt): string; overload;
  function UInt64ToStr(Value: Pointer): string; overload;
  procedure ShowErrorHint(AHandle: THandle); overload;
  procedure ShowErrorHint(AHandle: THandle; const ATitle, AText: string); overload;
  function CRC32(RawBuff: TMemoryDump): DWORD;
  function HexValueToInt64(Value: string; out HexValue: Int64): Boolean;

type
  TReadCondition = (
    rcReadIfReadAccessPresent,
    rcReadIfReadWriteAccessPresent,
    rcReadIfExecuteAccessPresent,
    rcReadAllwais);

  function CanRead(const MBI: TMemoryBasicInformation): Boolean;
  function CanWrite(const MBI: TMemoryBasicInformation): Boolean;
  function CanExecute(const MBI: TMemoryBasicInformation): Boolean;

    /// <summary>
    ///  Reads data from a remote process
    ///  IMPORTANT!!!
    ///  If the SuspendProcess flag is not enabled in the settings, then
    ///  ReadCondition set to rcReadAllwais is treated as
    ///  rcReadIfReadAccessPresent
    /// </summary>
    /// <param name="Process">the process handle</param>
    /// <param name="Address">the address to read from</param>
    /// <param name="OutBuffer">the buffer the data is read into</param>
    /// <param name="Size">
    ///  [in] the size of OutBuffer;
    ///  [out] the size of the data actually read
    /// </param>
    /// <param name="RegionSize">
    ///  the size from Address to the end of the region
    /// </param>
    /// <param name="ReadCondition">the read parameters</param>
    /// <remarks>
    ///  [ru] Функция читает данные с удаленного процесса
    ///  in     Process - хэндл процесса
    ///  in     Address - адрес с которого нужно читать
    ///  in     OutBuffer - буффер в который происходит чтение
    ///  in/out Size - размер OutBuffer (после вызова, размер зачитанных данных)
    ///  out    RegionSize - размер от Address до конца региона
    ///  in     ReadCondition - параметры чтения
    ///  ВАЖНО!!!
    ///  Если в настройках не включен флаг SuspendProcess, то ReadCondition
    ///  установленный в rcReadAllwais трактуется как rcReadIfReadAccessPresent
    /// </remarks>
  function ReadProcessData(Process: THandle; Address, OutBuffer: Pointer;
    var Size: NativeUInt; out RegionSize: NativeUInt;
    ReadCondition: TReadCondition): Boolean;
  function WriteProcessData(Process: THandle; Address, InBuffer: Pointer;
    Size: NativeUInt): Boolean;

  function OpenProcessWithReconnect: THandle;
  function OpenExplorerAndSelectFile(const Path: string): Boolean;

  function ToDpi(Value: Integer; CustomDPI: Integer): Integer;
  function DpiRect(const Value: TRect; CustomDPI: Integer): TRect;

  function GetMemAlloc: Int64;

  procedure FixVirtualStringTreeDpiBug(Value: TVirtualStringTree);

type
  TVersionInfo = record
    Major, Minor, Release, Build: Integer;
    Beta: Boolean;
    class operator GreaterThan(const A, B: TVersionInfo): Boolean;
  end;

  function GetVersionInfo(var Info: TVersionInfo): Boolean;

type
  TReseaseInfo = record
    Version,
    HtmlUrl,
    DownloadUrl,
    Body,
    DownloadCount,
    PublishedDate,
    ErrorData: string;
    VerInfo: TVersionInfo;
  end;

  function GetLatestRelease(const ProxySettings: TProxySettings; out Info: TReseaseInfo): Boolean;

implementation

{$IFNDEF UNIT_TEST}
uses
  uProcessMM;
{$ENDIF}

var
  hShell32: HMODULE = 0;
var
  _IsUserAnAdmin: function(): BOOL; stdcall = nil;

function CheckIsAdmin: Boolean;
begin
  if Assigned(_IsUserAnAdmin) then
    Result := _IsUserAnAdmin()
  else
  begin
    Result := True;
    if hShell32 = 0 then
      hShell32 := LoadLibrary(shell32);
    if hShell32 > HINSTANCE_ERROR then
    begin
      _IsUserAnAdmin := GetProcAddress(hShell32, 'IsUserAnAdmin');
      if Assigned(_IsUserAnAdmin) then
        Result := _IsUserAnAdmin();
    end;
  end;
end;

function LaunchExecutable(const FilePath, Param, Verb: string): THandle;
var
  SEI: TShellExecuteInfo;
begin
  ZeroMemory(@SEI, SizeOf(TShellExecuteInfo));
  SEI.cbSize := SizeOf(TShellExecuteInfo);
  SEI.lpFile := PChar(FilePath);
  SEI.lpDirectory := PChar(ExtractFilePath(FilePath));
  SEI.lpParameters := PChar(Param);
  SEI.lpVerb := PChar(Verb);
  SEI.fMask := SEE_MASK_NOCLOSEPROCESS;
  SEI.nShow := SW_SHOWNORMAL;
  if ShellExecuteEx(@SEI) then
    Result := SEI.hProcess
  else
    Result := 0;
end;

function RestartAsAdmin: Boolean;
begin
  Result := LaunchExecutable(ParamStr(0), ParamStr(1), 'runas') <> 0;
end;

function Run64App(const FilePath, Param: string): THandle;
const
  Space = ' ';
var
  R: TResourceStream;
  ProcessParam: string;
  I: Integer;
begin
  ProcessParam := EmptyStr;
  for I := 1 to ParamCount do
    ProcessParam := ProcessParam + Space + ParamStr(I);
  if Length(ProcessParam) > 0 then
    ProcessParam := Space + ProcessParam;

  if not FileExists(FilePath) then
  begin
    R := TResourceStream.Create(HInstance, 'PE64_IMAGE', RT_RCDATA);
    try
      R.SaveToFile(FilePath);
    finally
      R.Free;
    end;
  end;

  Result := LaunchExecutable(FilePath, Param + ProcessParam);
end;

function SetDebugPriv: Boolean;
var
  hToken: THandle;
  Tkp: TTokenPrivileges;
  ReturnLength: Cardinal;
begin
  Result := False;
  if OpenProcessToken(GetCurrentProcess,
    TOKEN_ADJUST_PRIVILEGES or TOKEN_QUERY, hToken) then
  try
    if LookupPrivilegeValue(nil,
      PChar('SeDebugPrivilege'), Tkp.Privileges[0].Luid) then
    begin
      Tkp.PrivilegeCount := 1;
      Tkp.Privileges[0].Attributes := SE_PRIVILEGE_ENABLED;
      Result := AdjustTokenPrivileges(hToken, False, Tkp, 0, nil, ReturnLength);
    end;
  finally
    CloseHandle(hToken);
  end;
end;

function GetProcessFullPath(APid: Cardinal): string;
var
  hModuleSnap: THandle;
  ModuleEntry: TModuleEntry32;
begin
  Result := '';
  hModuleSnap := CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, APid);
  if (hModuleSnap = INVALID_HANDLE_VALUE) then Exit;
  try
    FillChar(ModuleEntry, SizeOf(TModuleEntry32), #0);
    ModuleEntry.dwSize := SizeOf(TModuleEntry32);
    if not Module32First(hModuleSnap, ModuleEntry) then Exit;
    Result := PChar(@ModuleEntry.szExePath[0]);
  finally
    CloseHandle(hModuleSnap);
  end;
end;

function GetProcessIco(APid: Cardinal): HICON;
var
  lpiIcon: Word;
begin
  lpiIcon := 0;
  Result := ExtractAssociatedIcon(HInstance,
    PChar(GetProcessFullPath(APid)), lpiIcon);
end;

procedure ConcatenateStrings(var A: string; const B: string);
begin
  if Trim(A) = '' then
    A := A + B
  else
    A := A + ', ' + B;
end;

function SizeToStr(Value: NativeUInt): string;
begin
  if Value = 0 then Exit('');
  if Value div 1024 = 0 then
    Result := IntToStr(Value)
  else
    Result := IntToStr(Value div 1024) + ' K';
end;

function SizeToStr2(Value: NativeUInt): string;
begin
  if Value div 1024 = 0 then
    Result := IntToStr(Value)
  else
    Result := IntToStr(Value div 1024) + ' K';
end;

function SizeToStr3(Value: Int64): string;
const
  Units: array[0..4] of string = ('bytes', 'KB', 'MB', 'GB', 'TB');
var
  Size: Double;
  UnitIdx: Integer;
  FS: TFormatSettings;
begin
  FS := TFormatSettings.Invariant;
  if Value < 1024 then
    Exit(Format('%d %s', [Value, Units[0]]));
  Size := Value;
  UnitIdx := 0;
  while (Size >= 1024) and (UnitIdx < High(Units)) do
  begin
    Size := Size / 1024;
    Inc(UnitIdx);
  end;
  Result := Format('%.2f %s', [Size, Units[UnitIdx]], FS);
end;

function UInt64ToStr(Value: NativeUInt): string;
begin
  // No leading zeros needed
//  if MemoryMapCore.Process64 then
//    Result := IntToHex(Value, 16)
//  else
    Result := IntToHex(Value, 8);
end;

function UInt64ToStr(Value: Pointer): string;
begin
  Result := UInt64ToStr(NativeUInt(Value));
end;

procedure ShowErrorHint(AHandle: THandle);
begin
  ShowErrorHint(AHandle,
    'Unacceptable Character',
    'You can only type a number here.');
end;

procedure ShowErrorHint(AHandle: THandle; const ATitle, AText: string); overload;
var
  BaloonTip: TEditBalloonTip;
begin
  BaloonTip.cbStruct := SizeOf(TEditBalloonTip);
  BaloonTip.pszTitle := PChar(ATitle);
  BaloonTip.pszText := PChar(AText);
  BaloonTip.ttiIcon := TTI_ERROR;
  SendMessage(AHandle, EM_SHOWBALLOONTIP, 0, LPARAM(@BaloonTip));
end;

function CanRead(const MBI: TMemoryBasicInformation): Boolean;
begin
  Result := MBI.State = MEM_COMMIT;
  if Result then
    Result := MBI.Protect and (
      PAGE_EXECUTE or
      PAGE_EXECUTE_READ or
      PAGE_EXECUTE_READWRITE or
      PAGE_EXECUTE_WRITECOPY or
      PAGE_READONLY or
      PAGE_READWRITE or
      PAGE_WRITECOPY) <> 0;
  if Result then
    Result := (MBI.Protect and PAGE_GUARD) = 0;
end;

function CanWrite(const MBI: TMemoryBasicInformation): Boolean;
const
  PAGE_WRITECOMBINE = $400;
begin
  Result := MBI.State = MEM_COMMIT;
  if Result then
    Result := MBI.Protect and (
      PAGE_EXECUTE_WRITECOPY or
      PAGE_EXECUTE_READWRITE or
      PAGE_WRITECOPY or
      PAGE_READWRITE or
      PAGE_WRITECOMBINE) <> 0;
  if Result then
    Result := (MBI.Protect and PAGE_GUARD) = 0;
end;

function CanExecute(const MBI: TMemoryBasicInformation): Boolean;
begin
  Result := MBI.State = MEM_COMMIT;
  if Result then
    Result := MBI.Protect and (
      PAGE_EXECUTE or
      PAGE_EXECUTE_READ or
      PAGE_EXECUTE_READWRITE or
      PAGE_EXECUTE_WRITECOPY) <> 0;
  if Result then
    Result := (MBI.Protect and PAGE_GUARD) = 0;
end;

function ReadProcessData(Process: THandle; Address, OutBuffer: Pointer;
  var Size: NativeUInt; out RegionSize: NativeUInt;
  ReadCondition: TReadCondition): Boolean;
var
  MBI: TMemoryBasicInformation;
  dwLength: Cardinal;
  OldProtect: Cardinal;
  ProtectChanged: Boolean;
begin
  Result := False;
  ProtectChanged := False;
  dwLength := SizeOf(TMemoryBasicInformation);
  RegionSize := 0;
  if VirtualQueryEx(Process,
    Address, MBI, dwLength) <> dwLength then Exit;

  // If the memory region containing KUSER_SHARED_DATA,
  // whose protection attribute is PAGE_READONLY,
  // is explicitly assigned PAGE_READONLY once again,
  // updating of this structure is disabled on 64-bit Windows 7.
  // As a consequence, GetTickCount and similar functions cease to work.
  // Therefore, these redundant operations are skipped.

  // [ru] Если на регион в котором расположена KUSER_SHARED_DATA
  // и который имеет атрибуты защиты PAGE_READONLY
  // принудительно выставить еще раз PAGE_READONLY
  // то в Windows 7 64 бита отключается обновление этой структуры
  // и как следствие перестает работать GetTickCount и прочее
  // поэтому отключаем лишние телодвижения

  if (ReadCondition = rcReadAllwais) and CanRead(MBI) then
    ReadCondition := rcReadIfReadAccessPresent;

  RegionSize := MBI.RegionSize -
    (NativeUInt(Address) - NativeUInt(MBI.BaseAddress));

  case ReadCondition of
    rcReadIfReadAccessPresent:
      if not CanRead(MBI) then
      begin
        Size := 0;
        Exit;
      end;
    rcReadIfReadWriteAccessPresent:
      if not (CanRead(MBI) and CanWrite(MBI)) then
      begin
        Size := 0;
        Exit;
      end;
    rcReadIfExecuteAccessPresent:
      if not CanExecute(MBI) then
      begin
        Size := 0;
        Exit;
      end;
    rcReadAllwais:
    begin
      if MBI.State <> MEM_COMMIT then
      begin
        Size := 0;
        Exit;
      end;
      ProtectChanged := VirtualProtectEx(Process, MBI.BaseAddress,
        MBI.RegionSize, PAGE_READONLY, OldProtect);
    end;
  end;

  // clamp the size so it doesn’t exceed the region boundar
  // [ru] рассчет предельного размера, чтобы он не вышел за границу региона

  if Size > RegionSize then
    Size := RegionSize;

  Result := ReadProcessMemory(Process, Address,
    OutBuffer, Size, Size);

  if ProtectChanged then
    VirtualProtectEx(Process, MBI.BaseAddress,
      MBI.RegionSize, OldProtect, OldProtect);
end;

function WriteProcessData(Process: THandle; Address, InBuffer: Pointer;
  Size: NativeUInt): Boolean;
var
  MBI: TMemoryBasicInformation;
  dwLength: Cardinal;
  OldProtect: Cardinal;
  SystemInfo: TSystemInfo;
  PageMask, RegionEnd, ProtectStart, ProtectEnd: NativeUInt;
begin
  Result := False;
  dwLength := SizeOf(TMemoryBasicInformation);
  if VirtualQueryEx(Process,
    Address, MBI, dwLength) <> dwLength then Exit;
  if CanWrite(MBI) then
    Result := WriteProcessMemory(Process, Address, InBuffer, Size, Size)
  else
  begin
    GetSystemInfo(SystemInfo);
    PageMask := NativeUInt(SystemInfo.dwPageSize) - 1;
    RegionEnd := NativeUInt(MBI.BaseAddress) + MBI.RegionSize;
    ProtectStart := NativeUInt(Address) and not PageMask;
    ProtectEnd := (NativeUInt(Address) + Size + PageMask) and not PageMask;
    if ProtectEnd > RegionEnd then
      ProtectEnd := RegionEnd;
    if not VirtualProtectEx(Process, Pointer(ProtectStart),
      ProtectEnd - ProtectStart, PAGE_EXECUTE_READWRITE, OldProtect) then Exit;
    try
      Result := WriteProcessMemory(Process, Address, InBuffer, Size, Size);
    finally
      if not VirtualProtectEx(Process, Pointer(ProtectStart),
        ProtectEnd - ProtectStart, OldProtect, OldProtect) then
        Result := False;
    end;
  end;
end;

function CRC32(RawBuff: TMemoryDump): DWORD;
const
  CRC32Table : array[0..255] of DWORD =
    (
      $00000000, $77073096, $ee0e612c, $990951ba, $076dc419, $706af48f, $e963a535, $9e6495a3,
      $0edb8832, $79dcb8a4, $e0d5e91e, $97d2d988, $09b64c2b, $7eb17cbd, $e7b82d07, $90bf1d91,
      $1db71064, $6ab020f2, $f3b97148, $84be41de, $1adad47d, $6ddde4eb, $f4d4b551, $83d385c7,
      $136c9856, $646ba8c0, $fd62f97a, $8a65c9ec, $14015c4f, $63066cd9, $fa0f3d63, $8d080df5,
      $3b6e20c8, $4c69105e, $d56041e4, $a2677172, $3c03e4d1, $4b04d447, $d20d85fd, $a50ab56b,
      $35b5a8fa, $42b2986c, $dbbbc9d6, $acbcf940, $32d86ce3, $45df5c75, $dcd60dcf, $abd13d59,
      $26d930ac, $51de003a, $c8d75180, $bfd06116, $21b4f4b5, $56b3c423, $cfba9599, $b8bda50f,
      $2802b89e, $5f058808, $c60cd9b2, $b10be924, $2f6f7c87, $58684c11, $c1611dab, $b6662d3d,
      $76dc4190, $01db7106, $98d220bc, $efd5102a, $71b18589, $06b6b51f, $9fbfe4a5, $e8b8d433,
      $7807c9a2, $0f00f934, $9609a88e, $e10e9818, $7f6a0dbb, $086d3d2d, $91646c97, $e6635c01,
      $6b6b51f4, $1c6c6162, $856530d8, $f262004e, $6c0695ed, $1b01a57b, $8208f4c1, $f50fc457,
      $65b0d9c6, $12b7e950, $8bbeb8ea, $fcb9887c, $62dd1ddf, $15da2d49, $8cd37cf3, $fbd44c65,
      $4db26158, $3ab551ce, $a3bc0074, $d4bb30e2, $4adfa541, $3dd895d7, $a4d1c46d, $d3d6f4fb,
      $4369e96a, $346ed9fc, $ad678846, $da60b8d0, $44042d73, $33031de5, $aa0a4c5f, $dd0d7cc9,
      $5005713c, $270241aa, $be0b1010, $c90c2086, $5768b525, $206f85b3, $b966d409, $ce61e49f,
      $5edef90e, $29d9c998, $b0d09822, $c7d7a8b4, $59b33d17, $2eb40d81, $b7bd5c3b, $c0ba6cad,
      $edb88320, $9abfb3b6, $03b6e20c, $74b1d29a, $ead54739, $9dd277af, $04db2615, $73dc1683,
      $e3630b12, $94643b84, $0d6d6a3e, $7a6a5aa8, $e40ecf0b, $9309ff9d, $0a00ae27, $7d079eb1,
      $f00f9344, $8708a3d2, $1e01f268, $6906c2fe, $f762575d, $806567cb, $196c3671, $6e6b06e7,
      $fed41b76, $89d32be0, $10da7a5a, $67dd4acc, $f9b9df6f, $8ebeeff9, $17b7be43, $60b08ed5,
      $d6d6a3e8, $a1d1937e, $38d8c2c4, $4fdff252, $d1bb67f1, $a6bc5767, $3fb506dd, $48b2364b,
      $d80d2bda, $af0a1b4c, $36034af6, $41047a60, $df60efc3, $a867df55, $316e8eef, $4669be79,
      $cb61b38c, $bc66831a, $256fd2a0, $5268e236, $cc0c7795, $bb0b4703, $220216b9, $5505262f,
      $c5ba3bbe, $b2bd0b28, $2bb45a92, $5cb36a04, $c2d7ffa7, $b5d0cf31, $2cd99e8b, $5bdeae1d,
      $9b64c2b0, $ec63f226, $756aa39c, $026d930a, $9c0906a9, $eb0e363f, $72076785, $05005713,
      $95bf4a82, $e2b87a14, $7bb12bae, $0cb61b38, $92d28e9b, $e5d5be0d, $7cdcefb7, $0bdbdf21,
      $86d3d2d4, $f1d4e242, $68ddb3f8, $1fda836e, $81be16cd, $f6b9265b, $6fb077e1, $18b74777,
      $88085ae6, $ff0f6a70, $66063bca, $11010b5c, $8f659eff, $f862ae69, $616bffd3, $166ccf45,
      $a00ae278, $d70dd2ee, $4e048354, $3903b3c2, $a7672661, $d06016f7, $4969474d, $3e6e77db,
      $aed16a4a, $d9d65adc, $40df0b66, $37d83bf0, $a9bcae53, $debb9ec5, $47b2cf7f, $30b5ffe9,
      $bdbdf21c, $cabac28a, $53b39330, $24b4a3a6, $bad03605, $cdd70693, $54de5729, $23d967bf,
      $b3667a2e, $c4614ab8, $5d681b02, $2a6f2b94, $b40bbe37, $c30c8ea1, $5a05df1b, $2d02ef8d
    );
var
  I: Integer;
begin
  Result := $FFFFFFFF;
  for I := 0 to Length(RawBuff) - 1 do
    Result := ((Result shr 8) and $00FFFFFF) xor
      CRC32Table[(Result xor RawBuff[I]) and $FF];
  Result := Result xor $FFFFFFFF;
end;

function ByteValueToInt64(Value: string; out HexValue: Int64): Boolean;
var
  I: Integer;
  Tmp: string;
begin
  if Pos(' ', Value) = 0 then Exit(False);
  HexValue := 0;
  Tmp := '';
  for I := 0 to 7 do
  begin
    Tmp := Copy(Value, 1, 2) + Tmp;
    Delete(Value, 1, 3);
    if Value = '' then Break;
  end;
  Result := TryStrToInt64('$' + Tmp, HexValue);
end;

function HexValueToInt64(Value: string; out HexValue: Int64): Boolean;
begin
  HexValue := 0;
  Value := Trim(Value);
  Result := ByteValueToInt64(Value, HexValue);
  if Result then Exit;
  if Copy(Value, 1, 2) = '0x' then
    Delete(Value, 1, 2);
  if Value = '' then Exit(True);
  if LowerCase(Value[Length(Value)]) = 'h' then
    SetLength(Value, Length(Value) - 1);
  if Value = '' then Exit(True);
  if Value[1] = '$' then
    Result := TryStrToInt64(Value, HexValue)
  else
    Result := TryStrToInt64('$' + Value, HexValue);
end;

function OpenProcessWithReconnect: THandle;

  function TryOpenProcess: THandle;
  begin
    Result := OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ or
      PROCESS_VM_OPERATION, False, MemoryMapCore.PID);
  end;

begin
  Result := TryOpenProcess;
  if Result = 0 then
  begin
    {$IFNDEF UNIT_TEST}
    if dlgProcessMM.Reconnect then
    {$ENDIF}
      Result := TryOpenProcess;
    if Result = 0 then
      RaiseLastOSError;
  end;
end;

function OpenExplorerAndSelectFile(const Path: string): Boolean;

  function ParceURLName(const Value: string): string;
  const
    scFilePath: array [0..7] of Char = ('f', 'i', 'l', 'e', ':', '/', '/', '/');
  begin
    Result := Value;
    if Value = '' then Exit;
    if CompareMem(@scFilePath[0], @Value[1], 8) then
    begin
      Result := Copy(Value, 9, Length(Value));
      Result := StringReplace(Result, '/', '\', [rfReplaceAll]);
      Result := StringReplace(Result, '%20', ' ', [rfReplaceAll]);
      Result := IncludeTrailingPathDelimiter(Result);
    end;
  end;

var
  FilePresent: Boolean;
  iShellWindow: IShellWindows;
  iWB: IWebBrowserApp;
  spDisp: IDispatch;
  I: Integer;
  S, FilePath, FileName: string;
begin
  FilePresent := FileExists(Path);
  Result := FilePresent or DirectoryExists(Path);
  if not Result then Exit;

  if not FilePresent then
  begin
    ShellExecute(0, nil, PChar(Path), nil, nil, SW_SHOWNORMAL);
    Exit;
  end;

  FilePath := AnsiUpperCase(ExtractFilePath(Path));
  FileName := ExtractFileName(Path);
  iShellWindow := CoShellWindows.Create;
  for I := 0 to iShellWindow.Count - 1 do
  begin
    spDisp := iShellWindow.Item(I);
    if spDisp = nil then Continue;
    spDisp.QueryInterface(IWebBrowserApp, iWB);
    if iWB <> nil then
    begin
      S := ParceURLName(iWB.LocationURL);
      if AnsiUpperCase(S) = FilePath then
      begin
        SendMessage(iWB.HWnd, WM_SYSCOMMAND, SC_CLOSE, 0);
        Break;
      end;
    end;
  end;
  ShellExecute(0, 'open', 'explorer.exe',
    PChar('/select, ' + AnsiQuotedStr(Path, '"')), PChar(FilePath), SW_SHOWNORMAL);
end;

function ToDpi(Value: Integer; CustomDPI: Integer): Integer;
begin
  Result := MulDiv(Value, CustomDPI, USER_DEFAULT_SCREEN_DPI);
end;

function DpiRect(const Value: TRect; CustomDPI: Integer): TRect;
begin
  Result.Left := ToDpi(Value.Left, CustomDPI);
  Result.Right := ToDpi(Value.Right, CustomDPI);
  Result.Top := ToDpi(Value.Top, CustomDPI);
  Result.Bottom := ToDpi(Value.Bottom, CustomDPI);
end;

function GetMemAlloc: Int64;
{$WARNINGS OFF}
var
  Heap: THeapStatus;
begin
  Heap := GetHeapStatus;
  Result := Heap.Overhead + Heap.TotalAllocated;
{$WARNINGS ON}
end;

type
  TVTAccess = class(TBaseVirtualTree);

procedure FixVirtualStringTreeDpiBug(Value: TVirtualStringTree);

  function CalcSubTreeHeight(Node: PVirtualNode): Cardinal;
  var
    Child: PVirtualNode;
    ShowFiltered: Boolean;
  begin
    ShowFiltered := toShowFilteredNodes in Value.TreeOptions.PaintOptions;
    Result := 0;
    if (Node = Value.RootNode) or ShowFiltered or not (vsFiltered in Node.States) then
    begin
      Node.SetNodeHeight(Value.DefaultNodeHeight);
      Result := Node.NodeHeight;
      if (Node = Value.RootNode) or (vsExpanded in Node.States) then
      begin
        Child := Node.FirstChild;
        while Assigned(Child) do
        begin
          if not (vsDeleting in Child.States) then
            Inc(Result, CalcSubTreeHeight(Child));
          Child := Child.NextSibling;
        end;
      end;
    end;
    Node.TotalHeight := Result;
  end;

begin
  Value.BeginUpdate;
  try
    Value.DefaultNodeHeight := MulDiv(18, TVTAccess(Value).FCurrentPPI, USER_DEFAULT_SCREEN_DPI);
    CalcSubTreeHeight(Value.RootNode);
  finally
    Value.EndUpdate;
  end;
  TVTAccess(Value).UpdateVerticalRange;
  TVTAccess(Value).UpdateScrollBars(True);
end;

{ TVersionInfo }

class operator TVersionInfo.GreaterThan(const A, B: TVersionInfo): Boolean;
begin
  if A.Major <> B.Major then Exit(A.Major > B.Major);
  if A.Minor <> B.Minor then Exit(A.Minor > B.Minor);
  if A.Release <> B.Release then Exit(A.Release > B.Release);
  Result := A.Build > B.Build;
end;

function GetVersionInfo(var Info: TVersionInfo): Boolean;
const
  VFF_PRERELEASE = 2;
var
  VerInfoSize, Dummy: DWORD;
  PVerBbuff, PFixed: Pointer;
  FixLength: UINT;
begin
  Info := Default(TVersionInfo);
  VerInfoSize := GetFileVersionInfoSize(PChar(ParamStr(0)), Dummy);
  Result := False;
  if VerInfoSize > 0 then
  begin
    GetMem(PVerBbuff, VerInfoSize);
    try
      if GetFileVersionInfo(PChar(ParamStr(0)), 0, VerInfoSize, PVerBbuff) then
      begin
        if VerQueryValue(PVerBbuff, '\', PFixed, FixLength) then
        begin
          Info.Major := PVSFixedFileInfo(PFixed)^.dwFileVersionMS shr 16;
          Info.Minor := PVSFixedFileInfo(PFixed)^.dwFileVersionMS and $FFFF;
          Info.Release := PVSFixedFileInfo(PFixed)^.dwFileVersionLS shr 16;
          Info.Build := PVSFixedFileInfo(PFixed)^.dwFileVersionLS and $FFFF;
          Info.Beta := PVSFixedFileInfo(PFixed)^.dwFileFlags and VFF_PRERELEASE <> 0;
          Result := True;
        end;
      end;
    finally
      FreeMem(PVerBbuff);
    end;
  end;
end;

function TryParseVersion(const VerStr: string; out AInfo: TVersionInfo): Boolean;
var
  S: string;
  Parts: TArray<string>;
  DashPos: Integer;
begin
  Result := False;
  AInfo := Default(TVersionInfo);
  S := VerStr.Trim;

  if (S <> '') and (CharInSet(S[1], ['v', 'V'])) then
    Delete(S, 1, 1);

  DashPos := Pos('-', S);
  if DashPos > 0 then
    S := Copy(S, 1, DashPos - 1);

  Parts := S.Split(['.']);
  if Length(Parts) < 3 then
    Exit;
  if not TryStrToInt(Parts[0], AInfo.Major) then Exit;
  if not TryStrToInt(Parts[1], AInfo.Minor) then Exit;
  if not TryStrToInt(Parts[2], AInfo.Release) then Exit;

  Result := True;
end;

function GitHubDateToLocalStr(const ISODate: string): string;
var
  Dt: TDateTime;
begin
  try
    Dt := ISO8601ToDate(ISODate, False);
    Result := FormatDateTime('dd.mm.yyyy hh:nn', Dt);
  except
    Result := ISODate;
  end;
end;

function GetLatestRelease(const ProxySettings: TProxySettings; out Info: TReseaseInfo): Boolean;
const
  CheckUrl = 'https://api.github.com/repos/AlexanderBagel/ProcessMemoryMap/releases/latest';
  AssetName = 'pmm.zip';
var
  Json, PublishedDate: string;
  SymSrv: TSymSrv;
  JsonObj: TJSONObject;
  JsonVal: TJSONValue;
  Assets: TJSONArray;
  Asset: TJSONValue;
  I: Integer;
begin
  Result := False;
  Info := Default(TReseaseInfo);

  SymSrv := TSymSrv.Create;
  try
    SymSrv.ProxySettings := ProxySettings;
    if not SymSrv.DownloadJson(CheckUrl, Json) then
    begin
      Info.ErrorData := Format('Error (HTTP Status: %d, Last Error: %d): %s',
        [SymSrv.LastHttpStatus, SymSrv.LastErrorCode, SymSrv.LastError]);
      Exit;
    end;

    JsonVal := TJSONObject.ParseJSONValue(Json);
    if JsonVal = nil then
    begin
      Info.ErrorData := 'Error: failed to parse JSON response';
      Exit;
    end;

    try
      if not (JsonVal is TJSONObject) then
      begin
        Info.ErrorData := 'Error: unexpected JSON format';
        Exit;
      end;
      JsonObj := TJSONObject(JsonVal);

      JsonObj.TryGetValue<string>('tag_name', Info.Version);
      JsonObj.TryGetValue<string>('html_url', Info.HtmlUrl);
      JsonObj.TryGetValue<string>('body', Info.Body);
      if JsonObj.TryGetValue<string>('published_at', PublishedDate) then
        Info.PublishedDate := GitHubDateToLocalStr(PublishedDate);

      if JsonObj.TryGetValue<TJSONArray>('assets', Assets) then
      begin
        for I := 0 to Assets.Count - 1 do
        begin
          Asset := Assets.Items[I];
          if (Asset is TJSONObject) and
             (TJSONObject(Asset).GetValue<string>('name') = 'pmm.zip') then
          begin
            TJSONObject(Asset).TryGetValue<string>('browser_download_url', Info.DownloadUrl);
            TJSONObject(Asset).TryGetValue<string>('download_count', Info.DownloadCount);
            Break;
          end;
        end;
      end;

      Result := TryParseVersion(Info.Version, Info.VerInfo);

    finally
      JsonVal.Free;
    end;

  finally
    SymSrv.Free;
  end;
end;

end.
