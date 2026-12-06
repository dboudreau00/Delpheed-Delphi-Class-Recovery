unit uNewOutput;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$H+}
{$ENDIF}

interface

uses SysUtils;

procedure WriteNewOutput(const Destination: string; const Data: TBytes);

implementation

uses Windows, Classes;

procedure WriteNewOutput(const Destination: string; const Data: TBytes);
var
  TempName: string;
  Id: TGUID;
  Handle: THandle;
  Stream: THandleStream;
begin
  if CreateGUID(Id) <> 0 then
    raise EStreamError.Create('Cannot allocate temporary output name');
  TempName := ExtractFilePath(ExpandFileName(Destination)) + GUIDToString(Id) + '.tmp';
  Handle := CreateFile(PChar(TempName), GENERIC_WRITE, 0, nil, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, 0);
  if Handle = INVALID_HANDLE_VALUE then RaiseLastOSError;
  try
    try
      Stream := THandleStream.Create(Handle);
      try
        if Length(Data) > 0 then Stream.WriteBuffer(Data[0], Length(Data));
      finally
        Stream.Free;
      end;
    finally
      CloseHandle(Handle);
    end;
    if not MoveFile(PChar(TempName), PChar(Destination)) then
      raise EStreamError.CreateFmt('Cannot publish "%s": %s',
        [Destination, SysErrorMessage(GetLastError)]);
  finally
    SysUtils.DeleteFile(TempName);
  end;
end;

end.
