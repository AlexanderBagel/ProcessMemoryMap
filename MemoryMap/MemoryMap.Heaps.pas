////////////////////////////////////////////////////////////////////////////////
//
//  ****************************************************************************
//  * Project   : Process Memory Map
//  * Unit Name : MemoryMap.Heaps.pas
//  * Purpose   : The class collects data about the process's heaps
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

unit MemoryMap.Heaps;

interface

uses
  Winapi.Windows,
  SysUtils,
  Classes,
  Generics.Collections,
  Winapi.TlHelp32;

type
  THeapEntry = record
    Address: ULONG_PTR;
    Size: SIZE_T;
    Flags: ULONG;
  end;

  THeapData = record
    ID: DWORD;
    Wow64: Boolean;
    Entry: THeapEntry;
  end;

  THeapProgressEvent = reference to procedure(const Step: string; APecent: Integer);

  THeap = class
  private
    FData: TList<THeapData>;
    FProgress: THeapProgressEvent;
  protected
    procedure DoProgress(const Step: string; APecent: Integer);
    procedure Update(PID: Cardinal; hProcess: THandle);
  public
    constructor Create; overload;
    constructor Create(PID: Cardinal; hProcess: THandle); overload;
    destructor Destroy; override;
    property Data: TList<THeapData> read FData;
    property OnProgress: THeapProgressEvent read FProgress write FProgress;
  end;

implementation

uses
  System.SyncObjs,
  MemoryMap.Core,
  MemoryMap.NtDll;

const
  HANDOFF_PENDING = 0;
  HANDOFF_DONE = 1;
  HANDOFF_ABANDONED = 2;

type
  THeapQueryState = class
  public
    PID: Cardinal;
    DbgBuffer: PRtlDebugInformation;
    Status: DWORD;
    Progress: Integer;
    Handoff: Integer;
    Finished: TEvent;
    constructor Create(APID: Cardinal);
    destructor Destroy; override;
  end;

{ THeapQueryState }

constructor THeapQueryState.Create(APID: Cardinal);
begin
  PID := APID;
  Finished := TEvent.Create(nil, True, False, '');
end;

destructor THeapQueryState.Destroy;
begin
  Finished.Free;
  inherited;
end;

function IsSmallBuffStatus(Value: DWORD): Boolean;
const
  STATUS_BUFFER_TOO_SMALL = $C0000023;
begin
  Result := (Value = STATUS_NO_MEMORY) or (Value = STATUS_BUFFER_TOO_SMALL);
end;

procedure QueryHeapDebugInformation(State: THeapQueryState);
const
  HEAP_QUERY_MIN_BUFFER_SIZE = $400000;
  HEAP_QUERY_MAX_BUFFER_SIZE = $40000000;
  HEAP_QUERY_FLAGS = RTL_QUERY_PROCESS_HEAP_SUMMARY or RTL_QUERY_PROCESS_HEAP_ENTRIES;
var
  BuffSize: NativeUInt;
begin

  // since the sequence Heap32ListFirst, Heap32ListNext, Heap32First, Heap32Next
  // runs quite slowly due to the constant call
  // to RtlQueryProcessDebugInformation on every iteration, we will replace that call
  // with equivalent code without unnecessary duplication
  // Creating a debug buffer

  // [ru] т.к. связка Heap32ListFirst, Heap32ListNext, Heap32First, Heap32Next
  // работает достаточно медленно, из-за постоянного вызова
  // RtlQueryProcessDebugInformation на каждой итерации, мы заменим ее вызов
  // аналогичным кодом без ненужного дубляжа
  // Создаем отладочный буффер

  try
    BuffSize := HEAP_QUERY_MIN_BUFFER_SIZE;
    State.DbgBuffer := RtlCreateQueryDebugBuffer(BuffSize, False);
    while State.DbgBuffer <> nil do
    begin
      State.Status := RtlQueryProcessDebugInformation(
        State.PID, HEAP_QUERY_FLAGS, State.DbgBuffer);
      TInterlocked.Increment(State.Progress);
      if not IsSmallBuffStatus(State.Status) then Break;
      if BuffSize >= HEAP_QUERY_MAX_BUFFER_SIZE then Break;
      RtlDestroyQueryDebugBuffer(State.DbgBuffer);
      BuffSize := BuffSize shl 1;
      State.DbgBuffer := RtlCreateQueryDebugBuffer(BuffSize, False);
    end;
  finally
    if TInterlocked.CompareExchange(State.Handoff,
      HANDOFF_DONE, HANDOFF_PENDING) = HANDOFF_ABANDONED then
    begin

      // The waiting side left on timeout, we clean up ourselves
      // [ru] Ждущая сторона ушла по тайм-ауту, убираем сами

      if State.DbgBuffer <> nil then
        RtlDestroyQueryDebugBuffer(State.DbgBuffer);
      State.Free;
    end
    else
      State.Finished.SetEvent;
  end;
end;

{ THeap }

constructor THeap.Create(PID: Cardinal; hProcess: THandle);
begin
  Create;
  try
    Update(PID, hProcess);
  except
    FData.Clear;
  end;
end;

constructor THeap.Create;
begin
  FData := TList<THeapData>.Create;
end;

destructor THeap.Destroy;
begin
  FData.Free;
  inherited;
end;

procedure THeap.DoProgress(const Step: string; APecent: Integer);
begin
  if Assigned(FProgress) then
    FProgress(Step, APecent);
end;

function IsHeapArrayLayoutValid(pArrayStart: PByte; Stride: NativeUInt;
  HeapCount: Integer): Boolean;
var
  I: Integer;
  HeapBase: NativeUInt;
begin

  // A layout is valid if every heap has a non-nil,
  // page-aligned BaseAddress

  // [ru] Раскладка верна, если у каждой кучи BaseAddress не nil
  // и выровнен по странице

  Result := False;
  for I := 0 to HeapCount - 1 do
  begin
    HeapBase := NativeUInt(PRtlHeapInformation(pArrayStart +
      NativeUInt(I) * Stride)^.BaseAddress);
    if (HeapBase = 0) or ((HeapBase and $FFF) <> 0) then
      Exit;
  end;
  Result := True;
end;

function SelectHeapArrayLayout(pProcessHeaps: PRTL_PROCESS_HEAPS;
  out pArrayStart: PByte; out Stride: NativeUInt): Boolean;
const
  HEAP_INFORMATION_V2_TAG_SIZE = SizeOf(UInt64);
  HEAP_ARRAY_V2_ALIGNMENT = SizeOf(UInt64);
  HEAP_ARRAY_V2_OFFSET = (SizeOf(ULONG) + HEAP_ARRAY_V2_ALIGNMENT - 1) and
    not (HEAP_ARRAY_V2_ALIGNMENT - 1);
var
  HeapCount: Integer;
begin

  // FIX KB5022845 (Build 22621.1265) New Heap Structure
  // Chooses between the V1 layout (Win10 and older) and the V2 layout (Win11)
  // by checking the heap base addresses.

  // [ru] Фикс обновления KB5022845 (Build 22621.1265) Новая стируктура кучи
  // Выбирает между раскладкой V1 (Win10 и ниже) и V2 (Win11)
  // по базовым адресам куч.

  HeapCount := pProcessHeaps^.NumberOfHeaps;

  pArrayStart := PByte(@pProcessHeaps^.Heaps[0]);
  Stride := SizeOf(TRtlHeapInformation);
  if IsHeapArrayLayoutValid(pArrayStart, Stride, HeapCount) then
    Exit(True);

  pArrayStart := PByte(pProcessHeaps) + HEAP_ARRAY_V2_OFFSET;
  Stride := SizeOf(TRtlHeapInformation) + HEAP_INFORMATION_V2_TAG_SIZE;
  Result := IsHeapArrayLayoutValid(pArrayStart, Stride, HeapCount);
end;

procedure THeap.Update(PID: Cardinal; hProcess: THandle);
const
  RTL_HEAP_BUSY = 1;
  RTL_HEAP_SEGMENT = 2;
  RTL_HEAP_SETTABLE_VALUE = $10;
  RTL_HEAP_SETTABLE_FLAG1 = $20;
  RTL_HEAP_SETTABLE_FLAG2 = $40;
  RTL_HEAP_SETTABLE_FLAG3 = $80;
  RTL_HEAP_SETTABLE_FLAGS = $E0;
  RTL_HEAP_UNCOMMITTED_RANGE = $100;
  RTL_HEAP_PROTECTED_ENTRY = $200;
  RTL_HEAP_FIXED = (RTL_HEAP_BUSY or RTL_HEAP_SETTABLE_VALUE or
    RTL_HEAP_SETTABLE_FLAG2 or RTL_HEAP_SETTABLE_FLAG3 or
    RTL_HEAP_SETTABLE_FLAGS or RTL_HEAP_PROTECTED_ENTRY);
  ProgressHint = 'Loading heap... %d';

var
  I, A: Integer;
  pDbgBuffer: PRtlDebugInformation;
  pHeapInformation: PRtlHeapInformation;
  pHeapArrayStart: PByte;
  HeapStride: NativeUInt;
  pHeapEntry: PRtrHeapEntry;
  dwAddr, dwLastSize: ULONG_PTR;
  hit_seg_count: Integer;
  HeapData: THeapData;
  MaxCursor, LastPercent, CurrentPercent: Integer;
  State: THeapQueryState;
  LastProgress, CurrentProgress: Integer;
  QuerySucceeded: Boolean;
begin

  State := THeapQueryState.Create(PID);
  TThread.CreateAnonymousThread(procedure()
  begin

    // We check whether we can read the heap information right now.
    // If the process is being debugged and is suspended, the call to
    // RtlQueryProcessDebugInformation will hang forever, so the whole query
    // (including selecting the buffer size) is executed in a separate thread,
    // and the main one will monitor its progress.
    // We do not forcibly terminate the thread, since it may have acquired locks in ntdll.

    // [ru] Проверяем, можем ли мы сейчас прочитать информацию о кучах.
    // Если процесс под отладкой и остановлен, вызов RtlQueryProcessDebugInformation
    // зависнет навсегда, поэтому весь запрос (включая подбор размера буфера)
    // выполняется в отдельной нити, а главная будет следить за ее прогрессом.
    // Нить принудительно не завершаем, т.к. она могла захватить блокировки в ntdll.

    QueryHeapDebugInformation(State);
  end).Start;

  LastProgress := 0;
  while State.Finished.WaitFor(200) <> wrSignaled do
  begin
    CurrentProgress := TInterlocked.CompareExchange(State.Progress, 0, 0);
    if CurrentProgress = LastProgress then
    begin

      if TInterlocked.CompareExchange(State.Handoff,
        HANDOFF_ABANDONED, HANDOFF_PENDING) = HANDOFF_PENDING then
      begin
        // The thread is hung - we leave
        // [ru] Нить висит - уходим
        Exit;
      end;

      // Otherwise, we wait for a signal from the thread
      // [ru] В противном случае ждем сигнала от нити

      State.Finished.WaitFor(INFINITE);
      Break;
    end;
    LastProgress := CurrentProgress;
  end;

  // The thread has finished its work, the buffer now belongs to us
  // [ru] Нить закончила работу, буфер теперь принадлежит нам

  pDbgBuffer := State.DbgBuffer;
  QuerySucceeded := State.Status = STATUS_SUCCESS;
  State.Free;

  if pDbgBuffer <> nil then
  try

    // Requesting information about a process's heap list
    // [ru] Запрашиваем информацию по списку куч процесса

    DoProgress('Query Heap data...', 0);
    if QuerySucceeded and SelectHeapArrayLayout(pDbgBuffer^.Heaps,
      pHeapArrayStart, HeapStride) then
    begin
      LastPercent := 0;
      MaxCursor := pDbgBuffer^.Heaps^.NumberOfHeaps;

      for I := 0 to MaxCursor - 1 do
      begin

        CurrentPercent := Round(I / (MaxCursor / 100));
        if CurrentPercent <> LastPercent then
        begin
          LastPercent := CurrentPercent;
          DoProgress(Format(ProgressHint, [CurrentPercent]), CurrentPercent);
        end;

        HeapData.ID := I;

        pHeapInformation := PRtlHeapInformation(pHeapArrayStart +
          NativeUInt(I) * HeapStride);
        pHeapEntry := pHeapInformation^.Entries;
        if (pHeapEntry = nil) or (pHeapInformation^.NumberOfEntries = 0) then
          Continue;

        dwAddr := NativeUInt(pHeapEntry^.u.s2.FirstBlock) +
          pHeapInformation^.EntryOverhead;
        dwLastSize := 0;

        A := 0;
        while A < Integer(pHeapInformation^.NumberOfEntries) do
        try
          hit_seg_count := 0;

          while (A < Integer(pHeapInformation^.NumberOfEntries)) and
            ((pHeapEntry^.Flags and RTL_HEAP_SEGMENT) = RTL_HEAP_SEGMENT) do
          begin

            // If the block is marked with the RTL_HEAP_SEGMENT flag,
            // then we calculate the new address based on EntryOverhead

            // [ru] Если блок отмечен флагом RTL_HEAP_SEGMENT,
            // то рассчитываем новый адрес на основе EntryOverhead

            dwAddr := NativeUInt(pHeapEntry^.u.s2.FirstBlock) +
              pHeapInformation^.EntryOverhead;
            Inc(pHeapEntry);
            Inc(A);
            Inc(hit_seg_count);
          end;

          if A >= Integer(pHeapInformation^.NumberOfEntries) then
            Break;

          // If the block is not the very first one in the segment,
          // then the current block address is equal to the address
          // of the previous block plus the size of the previous block

          // [ru] Если блок не самый первый в сегменте, то текущий адрес блока равен
          // адресу предыдущего блока + размер предыдущего блока

          if hit_seg_count = 0 then
            Inc(dwAddr, dwLastSize);

          if pHeapEntry^.Flags and RTL_HEAP_SETTABLE_FLAG1 <> 0 then
            pHeapEntry^.Flags := LF32_MOVEABLE
          else
            if pHeapEntry^.Flags and RTL_HEAP_FIXED <> 0 then
              pHeapEntry^.Flags := LF32_FIXED
            else
              if pHeapEntry^.Flags and RTL_HEAP_UNCOMMITTED_RANGE <> 0 then
                pHeapEntry^.Flags := LF32_FREE;
          if pHeapEntry^.Flags = 0 then
            pHeapEntry^.Flags := LF32_FIXED;

          HeapData.Entry.Address := dwAddr;
          HeapData.Entry.Size := pHeapEntry^.Size;
          HeapData.Entry.Flags := pHeapEntry^.Flags;
          HeapData.Wow64 := False;
          FData.Add(HeapData);

          dwLastSize := pHeapEntry^.Size;
          Inc(pHeapEntry);
        finally
          Inc(A);
        end;
      end;
    end;
  finally
    RtlDestroyQueryDebugBuffer(pDbgBuffer);
  end;
end;

end.
