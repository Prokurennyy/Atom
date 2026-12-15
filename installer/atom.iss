; Установщик Atom (Inno Setup 6). Собирается автосборкой на GitHub:
;   ISCC.exe /DAppVersion=0.1.0-alpha.3 /DNumVersion=0.1.0 installer\atom.iss
;
; Куда что ставится:
;   программа — %LOCALAPPDATA%\Programs\Atom (для одного пользователя, без прав администратора)
;               или Program Files (если выбрать установку для всех пользователей);
;   данные    — %LOCALAPPDATA%\Atom (настройки, cookie, кэш), их создаёт сам Atom.

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif
#ifndef NumVersion
  #define NumVersion "0.0.0"
#endif
#define AppName "Atom"
#define AppExe "atom.exe"
#define WebView2Guid "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

[Setup]
AppId={{DA4A6A22-3B6E-403A-8BAD-518C777D3108}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Prokurennyy
AppPublisherURL=https://github.com/Prokurennyy/Atom
AppSupportURL=https://github.com/Prokurennyy/Atom/issues
AppUpdatesURL=https://github.com/Prokurennyy/Atom/releases
VersionInfoVersion={#NumVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=Atom-Setup-{#AppVersion}
SetupIconFile=..\crates\atom\assets\atom.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
WizardImageFile=wizard-large.bmp,wizard-large-2x.bmp
WizardSmallImageFile=wizard-small.bmp,wizard-small-2x.bmp
Compression=lzma2/ultra64
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
ShowLanguageDialog=auto

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "uk"; MessagesFile: "compiler:Languages\Ukrainian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
ru.InstallingWebView2=Установка движка Microsoft Edge WebView2…
uk.InstallingWebView2=Встановлення рушія Microsoft Edge WebView2…
en.InstallingWebView2=Installing the Microsoft Edge WebView2 runtime…
ru.DeleteData=Удалить также данные Atom: настройки, историю, cookie и кэш?%n%nЕсли собираетесь поставить Atom заново, нажмите «Нет».
uk.DeleteData=Видалити також дані Atom: налаштування, історію, cookie та кеш?%n%nЯкщо збираєтеся встановити Atom знову, натисніть «Ні».
en.DeleteData=Also delete Atom data: settings, history, cookies and cache?%n%nIf you plan to reinstall Atom, choose No.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\target\release\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
; Маленький загрузчик WebView2 от Microsoft (~2 МБ). Запускается, только если движка нет.
Source: "MicrosoftEdgeWebview2Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Check: NeedsWebView2

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{tmp}\MicrosoftEdgeWebview2Setup.exe"; Parameters: "/silent /install"; StatusMsg: "{cm:InstallingWebView2}"; Check: NeedsWebView2; Flags: waituntilterminated
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
; Тихое обновление из самого Atom (/RELAUNCH=1): запустить Atom снова от имени пользователя.
Filename: "{app}\{#AppExe}"; Flags: nowait runasoriginaluser; Check: IsRelaunch

[Code]
{ Движок установлен, если Microsoft записал его версию в реестр (для всех или для текущего пользователя). }
function HasWebView2(): Boolean;
var
  Version: String;
begin
  Result :=
    (RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{#WebView2Guid}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{#WebView2Guid}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0')) or
    (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{#WebView2Guid}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0'));
end;

function IsRelaunch(): Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;

function NeedsWebView2(): Boolean;
begin
  Result := not HasWebView2();
end;

{ При удалении спрашиваем про данные. Без вопроса (тихое удаление) данные остаются. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
    if MsgBox(CustomMessage('DeleteData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{localappdata}\Atom'), True, True, True);
end;
