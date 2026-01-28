#NoTrayIcon
#RequireAdmin
Global Const $0 = -3
Global Const $1 = 1
Global Const $2 = 4
Global Const $3 = 16
Global Const $4 = 0x1
Global Const $5 = 0x2
Global Const $6 = 0x0200
Global Const $7 = 0x00001000
Global Const $8 = 0x00002000
Global Const $9 = 0x00000004
Global Const $a = 0x00008000
Global Const $b = 0x00000008
Global Const $c = 0x00000010
Global Const $d = 0x00000020
Global Const $e = "SeDebugPrivilege"
Global Const $f = 0x00000002
Global Enum $g = 0, $h, $i, $j
Global Const $k = 0x00000008
Global Const $l = 0x00000020
Func _3(Const $m = @error, Const $n = @extended)
Local $o = DllCall("kernel32.dll", "dword", "GetLastError")
Return SetError($m, $n, $o[0])
EndFunc
Func _c($p, $q, $r, $s, $t = 0, $u = 0)
Local $o = DllCall("advapi32.dll", "bool", "AdjustTokenPrivileges", "handle", $p, "bool", $q, "struct*", $r, "dword", $s, "struct*", $t, "struct*", $u)
If @error Then Return SetError(@error, @extended, False)
Return Not($o[0] = 0)
EndFunc
Func _i($v = $i)
Local $o = DllCall("advapi32.dll", "bool", "ImpersonateSelf", "int", $v)
If @error Then Return SetError(@error, @extended, False)
Return Not($o[0] = 0)
EndFunc
Func _m($w, $x)
Local $o = DllCall("advapi32.dll", "bool", "LookupPrivilegeValueW", "wstr", $w, "wstr", $x, "int64*", 0)
If @error Or Not $o[0] Then Return SetError(@error + 10, @extended, 0)
Return $o[3]
EndFunc
Func _o($y, $0z = 0, $10 = False)
Local $o
If $0z = 0 Then
$o = DllCall("kernel32.dll", "handle", "GetCurrentThread")
If @error Then Return SetError(@error + 20, @extended, 0)
$0z = $o[0]
EndIf
$o = DllCall("advapi32.dll", "bool", "OpenThreadToken", "handle", $0z, "dword", $y, "bool", $10, "handle*", 0)
If @error Or Not $o[0] Then Return SetError(@error + 10, @extended, 0)
Return $o[4]
EndFunc
Func _p($y, $0z = 0, $10 = False)
Local $p = _o($y, $0z, $10)
If $p = 0 Then
Local Const $11 = 1008
If _3() <> $11 Then Return SetError(20, _3(), 0)
If Not _i() Then Return SetError(@error + 10, _3(), 0)
$p = _o($y, $0z, $10)
If $p = 0 Then Return SetError(@error, _3(), 0)
EndIf
Return $p
EndFunc
Func _q($p, $12, $13)
Local $14 = _m("", $12)
If $14 = 0 Then Return SetError(@error + 10, @extended, False)
Local Const $15 = "dword Count;align 4;int64 LUID;dword Attributes"
Local $16 = DllStructCreate($15)
Local $17 = DllStructGetSize($16)
Local $t = DllStructCreate($15)
Local $18 = DllStructGetSize($t)
Local $19 = DllStructCreate("int Data")
DllStructSetData($16, "Count", 1)
DllStructSetData($16, "LUID", $14)
If Not _c($p, False, $16, $17, $t, $19) Then Return SetError(2, @error, False)
DllStructSetData($t, "Count", 1)
DllStructSetData($t, "LUID", $14)
Local $1a = DllStructGetData($t, "Attributes")
If $13 Then
$1a = BitOR($1a, $f)
Else
$1a = BitAND($1a, BitNOT($f))
EndIf
DllStructSetData($t, "Attributes", $1a)
If Not _c($p, False, $t, $18, $16, $19) Then Return SetError(3, @error, False)
Return True
EndFunc
Global Const $1b = "handle hProc;ulong_ptr Size;ptr Mem"
Func _v(ByRef $1c)
Local $1d = DllStructGetData($1c, "Mem")
Local $1e = DllStructGetData($1c, "hProc")
Local $1f = _19($1e, $1d, 0, $a)
DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $1e)
If @error Then Return SetError(@error, @extended, False)
Return $1f
EndFunc
Func _12($1g, $1h, ByRef $1c)
Local $o = DllCall("user32.dll", "dword", "GetWindowThreadProcessId", "hwnd", $1g, "dword*", 0)
If @error Then Return SetError(@error + 10, @extended, 0)
Local $1i = $o[2]
If $1i = 0 Then Return SetError(1, 0, 0)
Local $y = BitOR($b, $c, $d)
Local $1e = _1a($y, False, $1i, True)
Local $1j = BitOR($8, $7)
Local $1d = _17($1e, 0, $1h, $1j, $9)
If $1d = 0 Then Return SetError(2, 0, 0)
$1c = DllStructCreate($1b)
DllStructSetData($1c, "hProc", $1e)
DllStructSetData($1c, "Size", $1h)
DllStructSetData($1c, "Mem", $1d)
Return $1d
EndFunc
Func _14(ByRef $1c, $1k, $1l, $1h)
Local $o = DllCall("kernel32.dll", "bool", "ReadProcessMemory", "handle", DllStructGetData($1c, "hProc"), "ptr", $1k, "struct*", $1l, "ulong_ptr", $1h, "ulong_ptr*", 0)
If @error Then Return SetError(@error, @extended, False)
Return $o[0]
EndFunc
Func _15(ByRef $1c, $1k, $1l = 0, $1h = 0, $1m = "struct*")
If $1l = 0 Then $1l = DllStructGetData($1c, "Mem")
If $1h = 0 Then $1h = DllStructGetData($1c, "Size")
Local $o = DllCall("kernel32.dll", "bool", "WriteProcessMemory", "handle", DllStructGetData($1c, "hProc"), "ptr", $1l, $1m, $1k, "ulong_ptr", $1h, "ulong_ptr*", 0)
If @error Then Return SetError(@error, @extended, False)
Return $o[0]
EndFunc
Func _17($1e, $1n, $1h, $1o, $1p)
Local $o = DllCall("kernel32.dll", "ptr", "VirtualAllocEx", "handle", $1e, "ptr", $1n, "ulong_ptr", $1h, "dword", $1o, "dword", $1p)
If @error Then Return SetError(@error, @extended, 0)
Return $o[0]
EndFunc
Func _19($1e, $1n, $1h, $1q)
Local $o = DllCall("kernel32.dll", "bool", "VirtualFreeEx", "handle", $1e, "ptr", $1n, "ulong_ptr", $1h, "dword", $1q)
If @error Then Return SetError(@error, @extended, False)
Return $o[0]
EndFunc
Func _1a($y, $1r, $1s, $1t = False)
Local $o = DllCall("kernel32.dll", "handle", "OpenProcess", "dword", $y, "bool", $1r, "dword", $1s)
If @error Then Return SetError(@error, @extended, 0)
If $o[0] Then Return $o[0]
If Not $1t Then Return SetError(100, 0, 0)
Local $p = _p(BitOR($l, $k))
If @error Then Return SetError(@error + 10, @extended, 0)
_q($p, $e, True)
Local $1u = @error
Local $1v = @extended
Local $1w = 0
If Not @error Then
$o = DllCall("kernel32.dll", "handle", "OpenProcess", "dword", $y, "bool", $1r, "dword", $1s)
$1u = @error
$1v = @extended
If $o[0] Then $1w = $o[0]
_q($p, $e, False)
If @error Then
$1u = @error + 20
$1v = @extended
EndIf
Else
$1u = @error + 30
EndIf
DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $p)
Return SetError($1u, $1v, $1w)
EndFunc
Func _1b($1g, $1x, $1y = 0, $1z = 0, $20 = 0, $21 = "wparam", $22 = "lparam", $23 = "lresult")
Local $o = DllCall("user32.dll", $23, "SendMessageW", "hwnd", $1g, "uint", $1x, $21, $1y, $22, $1z)
If @error Then Return SetError(@error, @extended, "")
If $20 >= 0 And $20 <= 4 Then Return $o[$20]
Return $o
EndFunc
Global Const $24 = "struct;uint Mask;int Item;int SubItem;uint State;uint StateMask;ptr Text;int TextMax;int Image;lparam Param;" & "int Indent;int GroupID;uint Columns;ptr pColumns;ptr piColFmt;int iGroup;endstruct"
Global $25
Func _2z($1g, $1x, $26, ByRef $27, $28 = 0, $29 = False, $2a = -1, $2b = False, $2c = $2a)
If $2a > 0 Then
DllStructSetData($27, $2a, DllStructGetPtr($28))
If $2a = $2c Then DllStructSetData($27, $2a + 1, DllStructGetSize($28))
EndIf
Local $1w
If IsHWnd($1g) Then
If($1g = $25) Or(DllCall("user32.dll", "dword", "GetWindowThreadProcessId", "hwnd", $1g, "dword*", 0)[2] = @AutoItPID) Then
$25 = $1g
$1w = DllCall("user32.dll", "lresult", "SendMessageW", "hwnd", $1g, "uint", $1x, "wparam", $26, "struct*", $27)[0]
Else
Local $2d = Ceiling(DllStructGetSize($27) / 16) * 16
Local $1c, $2e
Local $2f = 0
If($2a > 0) Or($2c = 0) Then $2f = DllStructGetSize($28)
Local $1d = _12($1g, $2d + $2f, $1c)
If $2f Then
$2e = $1d + $2d
If $2c Then
DllStructSetData($27, $2a, $2e)
Else
$26 = $2e
EndIf
_15($1c, $28, $2e, $2f)
EndIf
_15($1c, $27, $1d, $2d)
$1w = DllCall("user32.dll", "lresult", "SendMessageW", "hwnd", $1g, "uint", $1x, "wparam", $26, "ptr", $1d)[0]
If $2f And $2b Then
_14($1c, $2e, $28, $2f)
EndIf
If $29 Then _14($1c, $1d, $27, $2d)
_v($1c)
EndIf
Else
$1w = GUICtrlSendMsg($1g, $1x, $26, DllStructGetPtr($27))
EndIf
Return $1w
EndFunc
Global Const $2g = 0x0001
Global Const $2h = 0x0010
Global Const $2i = 0x0004
Global Const $2j = 0x0002
Global Const $2k = 0x1000
Global Const $2l = 0x0002
Global Const $2m = 0x8000
Global Const $2n = 0x0800
Global Const $2o = 0x0000
Global Const $2p = 0x0001
Global Const $2q = 0x00000001
Global Const $2r = 0x1000
Global Const $2s =($2r + 9)
Global Const $2t =($2r + 45)
Global Const $2u =($2r + 115)
Global Const $2v =($2r + 66)
Global Const $2w = 0x2000 + 6
Global Const $2x =($2r + 26)
Global Const $2y =($2r + 96)
Global Const $2z =($2r + 30)
Global Const $30 = 11
Global $31[1][$30]
Global $32, $33
Global $34 = DllStructCreate($24)
Global Const $35 = "uint Mask;int Fmt;int CX;ptr Text;int TextMax;int SubItem;int Image;int Order;int cxMin;int cxDefault;int cxIdeal"
Func _l3($1g, $26, $36 = 0)
Local $28, $1x
If _ln($1g) Then
$28 = $32
$1x = $2u
Else
$28 = $33
$1x = $2t
EndIf
Local $27 = $34
DllStructSetData($28, 1, "")
DllStructSetData($27, "Mask", $2q)
DllStructSetData($27, "SubItem", $36)
_2z($1g, $1x, $26, $27, $28, False, 6, True)
Return DllStructGetData($28, 1)
EndFunc
Func _lg($1g)
If IsHWnd($1g) Then
Return _1b($1g, $2v)
Else
Return GUICtrlSendMsg($1g, $2v, 0, 0)
EndIf
EndFunc
Func _ln($1g)
If Not IsDllStruct($32) Then
$32 = DllStructCreate("wchar Text[4096]")
$33 = DllStructCreate("char Text[4096]", DllStructGetPtr($32))
EndIf
If IsHWnd($1g) Then
Return _1b($1g, $2w) <> 0
Else
Return GUICtrlSendMsg($1g, $2w, 0, 0) <> 0
EndIf
EndFunc
Func _mj($1g, $26, $37, $38 = -1, $39 = -1, $3a = -1, $3b = False)
Local $3c[3] = [$2o, $2p, $2l]
Local $28, $1x
If _ln($1g) Then
$28 = $32
$1x = $2y
Else
$28 = $33
$1x = $2x
EndIf
Local $3d = DllStructCreate($35)
Local $3e = $2i
If $39 < 0 Or $39 > 2 Then $39 = 0
$3e = BitOR($3e, $2g)
Local $3f = $3c[$39]
If $38 <> -1 Then $3e = BitOR($3e, $2j)
If $3a <> -1 Then
$3e = BitOR($3e, $2h)
$3f = BitOR($3f, $2m, $2n)
Else
$3a = 0
EndIf
If $3b Then $3f = BitOR($3f, $2k)
DllStructSetData($28, 1, $37)
DllStructSetData($3d, "Mask", $3e)
DllStructSetData($3d, "Fmt", $3f)
DllStructSetData($3d, "CX", $38)
DllStructSetData($3d, "Image", $3a)
Local $1w = _2z($1g, $1x, $26, $3d, $28, False, 4)
Return $1w <> 0
EndFunc
Func _mm($1g, $3g, $38)
If IsHWnd($1g) Then
Return _1b($1g, $2z, $3g, $38)
Else
Return GUICtrlSendMsg($1g, $2z, $3g, $38)
EndIf
EndFunc
#Au3Stripper_Ignore_Funcs=__GUICtrlListView_Sort
Func __GUICtrlListView_Sort($3h, $3i, $1g)
Local $26, $3j, $3k, $3l
Local $28, $1x
If $31[$26][0] Then
$28 = $32
$1x = $2u
Else
$28 = $33
$1x = $2t
EndIf
Local $27 = $34
For $3m = 1 To $31[0][0]
If $1g = $31[$3m][1] Then
$26 = $3m
ExitLoop
EndIf
Next
If $31[$26][3] = $31[$26][4] Then
If Not $31[$26][7] Then
$31[$26][5] *= -1
$31[$26][7] = 1
EndIf
Else
$31[$26][7] = 1
EndIf
$31[$26][6] = $31[$26][3]
DllStructSetData($27, "Mask", $2q)
DllStructSetData($27, "SubItem", $31[$26][3])
_2z($1g, $1x, $3h, $27, $28, False, 6, True)
$3j = DllStructGetData($28, 1)
_2z($1g, $1x, $3i, $27, $28, False, 6, True)
$3k = DllStructGetData($28, 1)
If $31[$26][8] = 1 Then
If(StringIsFloat($3j) Or StringIsInt($3j)) Then $3j = Number($3j)
If(StringIsFloat($3k) Or StringIsInt($3k)) Then $3k = Number($3k)
EndIf
If $31[$26][8] < 2 Then
$3l = 0
If $3j < $3k Then
$3l = -1
ElseIf $3j > $3k Then
$3l = 1
EndIf
Else
$3l = DllCall('shlwapi.dll', 'int', 'StrCmpLogicalW', 'wstr', $3j, 'wstr', $3k)[0]
EndIf
$3l = $3l * $31[$26][5]
Return $3l
EndFunc
Global $3n = "Công Cụ Chặn Cập Nhật Driver Windows 10/11"
Global $3o = "1.2"
Global $3p, $3q, $3r, $3s, $3t
Global $3u, $3v, $3w
Global $3x, $3y, $3z, $40
Global $41
Global $42, $43, $44, $45, $46
Global $47, $48, $49
Global $4a = 0xFFFFFF
Global $4b = 0x0078D7
Global $4c = 0xFFFFFF
Global $4d = 0x28a745
Global $4e = 0xdc3545
Global $4f = 0x6c757d
Global $4g = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
Global $4h = "ExcludeWUDriversInQualityUpdate"
Global $4i = "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching"
Global $4j = "SearchOrderConfig"
Global $4k = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
Global $4l = "DenyDeviceIDs"
Global Enum $4m, $4n, $4o, $4p, $4q, $4r, $4s, $4t, $4u, $4v, $4w, $4x, $4y, $4z, $50, $51, $52, $53, $54, $55, $56, $57, $58, $59, $5a, $5b, $5c, $5d, $5e
Global $5f[30]
$5f[$4m] = "Công Cụ Chặn Cập Nhật Driver Windows 10/11"
$5f[$4n] = "Chặn Tổng Quát (All Drivers)"
$5f[$4o] = "Chặn Theo HW ID (Nâng Cao)"
$5f[$4p] = "TRẠNG THÁI HIỆN TẠI:"
$5f[$4q] = "ĐANG KIỂM TRA..."
$5f[$4r] = "Chức năng này chặn Windows Update tự động tải TẤT CẢ Driver." & @CRLF & "Khuyên dùng khi bạn muốn kiểm soát hoàn toàn việc cài Driver."
$5f[$4s] = "BẬT CHẶN UPDATE"
$5f[$4t] = "TẮT CHẶN (MẶC ĐỊNH)"
$5f[$4u] = "Phiên bản " & $3o & " | Chạy trên Windows 10/11"
$5f[$4v] = "Nhập Hardware ID (Ví dụ: PCI\VEN_10DE&DEV_1C03...):"
$5f[$4w] = "Thêm Chặn"
$5f[$4x] = "Danh Sách HW ID Đang Bị Chặn"
$5f[$4y] = "Xóa HW ID Đã Chọn"
$5f[$4z] = "ĐANG CHẶN CẬP NHẬT (ALL)"
$5f[$50] = "ĐANG CHO PHÉP CẬP NHẬT"
$5f[$51] = "Đã kích hoạt chặn cập nhật Driver thành công!"
$5f[$52] = "Không thể ghi Registry. Vui lòng chạy bằng quyền Admin!"
$5f[$53] = "Đã tắt chặn. Windows sẽ tự động cập nhật Driver."
$5f[$54] = "Vui lòng nhập HW ID!"
$5f[$55] = "Đã thêm HW ID vào danh sách chặn!"
$5f[$56] = "Vui lòng chọn HW ID cần xóa trong danh sách!"
$5f[$57] = "Đã xóa HW ID khỏi danh sách chặn."
$5f[$58] = "Không tìm thấy HW ID trong Registry để xóa."
$5f[$59] = "Trạng thái: ĐANG BẬT (Đang chặn %d ID)"
$5f[$5a] = "Trạng thái: ĐANG TẮT"
$5f[$5b] = "Trạng thái: ĐANG BẬT (Danh sách trống)"
$5f[$5c] = "Thành công"
$5f[$5d] = "Lỗi"
$5f[$5e] = "Thông báo"
Global $5g[30]
$5g[$4m] = "Windows 10/11 Driver Update Blocker Tool"
$5g[$4n] = "General Block (All Drivers)"
$5g[$4o] = "Block by HW ID (Advanced)"
$5g[$4p] = "CURRENT STATUS:"
$5g[$4q] = "CHECKING..."
$5g[$4r] = "This feature blocks Windows Update from downloading ALL Drivers." & @CRLF & "Recommended if you want full control over driver installation."
$5g[$4s] = "ENABLE BLOCK UPDATE"
$5g[$4t] = "DISABLE BLOCK (DEFAULT)"
$5g[$4u] = "Version " & $3o & " | Runs on Windows 10/11"
$5g[$4v] = "Enter Hardware ID (e.g., PCI\VEN_10DE&DEV_1C03...):"
$5g[$4w] = "Add Block"
$5g[$4x] = "Blocked HW ID List"
$5g[$4y] = "Delete Selected HW ID"
$5g[$4z] = "UPDATE BLOCKED (ALL)"
$5g[$50] = "UPDATE ALLOWED"
$5g[$51] = "Driver Update Blocking enabled successfully!"
$5g[$52] = "Cannot write to Registry. Please run as Administrator!"
$5g[$53] = "Blocking disabled. Windows will update drivers normally."
$5g[$54] = "Please enter a HW ID!"
$5g[$55] = "HW ID added to block list!"
$5g[$56] = "Please select a HW ID to delete!"
$5g[$57] = "HW ID removed from block list."
$5g[$58] = "HW ID not found in Registry to delete."
$5g[$59] = "Status: ON (Blocking %d IDs)"
$5g[$5a] = "Status: OFF"
$5g[$5b] = "Status: ON (List empty)"
$5g[$5c] = "Success"
$5g[$5d] = "Error"
$5g[$5e] = "Notice"
Global $5h = $5f
Func _nt()
$3p = GUICreate($3n, 600, 500, -1, -1)
GUISetBkColor($4a)
$47 = GUICtrlCreateMenu("Ngôn ngữ / Language")
$48 = GUICtrlCreateMenuItem("Tiếng Việt", $47)
$49 = GUICtrlCreateMenuItem("English", $47)
GUICtrlSetState($48, $1)
$42 = GUICtrlCreateLabel("  " & $3n, 0, 0, 600, 60, $6)
GUICtrlSetBkColor(-1, $4b)
GUICtrlSetColor(-1, $4c)
GUICtrlSetFont(-1, 16, 600, 0, "Segoe UI")
$3w = GUICtrlCreateTab(10, 70, 580, 380)
GUICtrlSetFont(-1, 10, 400, 0, "Segoe UI")
$3u = GUICtrlCreateTabItem($5f[$4n])
$43 = GUICtrlCreateLabel($5f[$4p], 50, 120, 500, 30, $4)
GUICtrlSetFont(-1, 12, 400, 0, "Segoe UI")
GUICtrlSetColor(-1, $4f)
$3q = GUICtrlCreateLabel("", 50, 155, 500, 40, $4)
GUICtrlSetFont(-1, 18, 800, 0, "Segoe UI")
$45 = GUICtrlCreateLabel($5f[$4r], 50, 210, 500, 50, $4)
GUICtrlSetFont(-1, 11, 400, 0, "Segoe UI Italic")
GUICtrlSetColor(-1, 0x555555)
$3r = GUICtrlCreateButton($5f[$4s], 80, 290, 200, 60)
GUICtrlSetFont(-1, 11, 600, 0, "Segoe UI")
$3s = GUICtrlCreateButton($5f[$4t], 320, 290, 200, 60)
GUICtrlSetFont(-1, 11, 600, 0, "Segoe UI")
$3v = GUICtrlCreateTabItem($5f[$4o])
$46 = GUICtrlCreateLabel($5f[$4v], 30, 110, 540, 20)
GUICtrlSetFont(-1, 10, 600, 0, "Segoe UI")
$3x = GUICtrlCreateInput("", 30, 135, 430, 30)
GUICtrlSetFont(-1, 10, 400, 0, "Segoe UI")
$3y = GUICtrlCreateButton($5f[$4w], 470, 135, 100, 30)
GUICtrlSetFont(-1, 9, 600, 0, "Segoe UI")
$40 = GUICtrlCreateListView($5f[$4x], 30, 180, 540, 200)
GUICtrlSetFont(-1, 9, 400, 0, "Segoe UI")
_mm($40, 0, 530)
$3z = GUICtrlCreateButton($5f[$4y], 30, 390, 150, 30)
GUICtrlSetFont(-1, 9, 400, 0, "Segoe UI")
$41 = GUICtrlCreateLabel("", 200, 395, 370, 20)
GUICtrlSetFont(-1, 9, 600, 0, "Segoe UI")
GUICtrlSetColor(-1, $4f)
GUICtrlCreateTabItem("")
Global $5i = GUICtrlCreateLabel("", 10, 460, 580, 20, $5)
GUICtrlSetColor(-1, 0xAAAAAA)
GUICtrlSetFont(-1, 9, 400, 0, "Segoe UI")
_nv()
_nw()
_nz()
GUISetState(@SW_SHOW)
While 1
Switch GUIGetMsg()
Case $0
Exit
Case $48
_nu("VN")
Case $49
_nu("EN")
Case $3r
_nx()
Case $3s
_ny()
Case $3y
_o0()
Case $3z
_o1()
EndSwitch
WEnd
EndFunc
Func _nu($5j)
If $5j = "VN" Then
$5h = $5f
GUICtrlSetState($48, $1)
GUICtrlSetState($49, $2)
Else
$5h = $5g
GUICtrlSetState($49, $1)
GUICtrlSetState($48, $2)
EndIf
_nv()
_nw()
_nz()
EndFunc
Func _nv()
WinSetTitle($3p, "", $5h[$4m])
GUICtrlSetData($42, "  " & $5h[$4m])
GUICtrlSetData($3u, $5h[$4n])
GUICtrlSetData($3v, $5h[$4o])
GUICtrlSetData($43, $5h[$4p])
GUICtrlSetData($45, $5h[$4r])
GUICtrlSetData($3r, $5h[$4s])
GUICtrlSetData($3s, $5h[$4t])
GUICtrlSetData($46, $5h[$4v])
GUICtrlSetData($3y, $5h[$4w])
GUICtrlSetData($3z, $5h[$4y])
GUICtrlSetData($5i, $5h[$4u])
Local $5k = GUICtrlGetHandle($40)
_mj($5k, 0, $5h[$4x], 530)
GUICtrlSetState($3w, $3)
EndFunc
Func _nw()
Local $5l = RegRead($4g, $4h)
Local $5m = RegRead($4i, $4j)
If $5l = 1 Then
GUICtrlSetData($3q, $5h[$4z])
GUICtrlSetColor($3q, $4d)
Else
GUICtrlSetData($3q, $5h[$50])
GUICtrlSetColor($3q, $4e)
EndIf
EndFunc
Func _nx()
Local $5n = RegWrite($4g, $4h, "REG_DWORD", 1)
Local $5o = RegWrite($4i, $4j, "REG_DWORD", 0)
If $5n = 1 Or $5o = 1 Then
MsgBox(64, $5h[$5c], $5h[$51])
Else
MsgBox(16, $5h[$5d], $5h[$52])
EndIf
_nw()
EndFunc
Func _ny()
Local $5n = RegWrite($4g, $4h, "REG_DWORD", 0)
Local $5o = RegWrite($4i, $4j, "REG_DWORD", 1)
If $5n = 1 Or $5o = 1 Then
MsgBox(64, $5h[$5c], $5h[$53])
Else
MsgBox(16, $5h[$5d], $5h[$52])
EndIf
_nw()
EndFunc
Func _nz()
GUICtrlSendMsg($40, $2s, 0, 0)
Local $5p = $4k & "\" & $4l
Local $5q = 0
Local $5r = 1
While 1
Local $5s = RegEnumVal($5p, $5r)
If @error Then ExitLoop
Local $5t = RegRead($5p, $5s)
GUICtrlCreateListViewItem($5t, $40)
$5r += 1
$5q += 1
WEnd
Local $5l = RegRead($4k, "DenyDeviceIDs")
If $5l = 1 Then
If $5q > 0 Then
Local $5u = StringReplace($5h[$59], "%d", String($5q))
GUICtrlSetData($41, $5u)
GUICtrlSetColor($41, $4d)
Else
GUICtrlSetData($41, $5h[$5b])
GUICtrlSetColor($41, 0xFF9800)
EndIf
Else
GUICtrlSetData($41, $5h[$5a])
GUICtrlSetColor($41, $4f)
EndIf
EndFunc
Func _o0()
Local $5v = GUICtrlRead($3x)
If $5v = "" Then
MsgBox(48, $5h[$5e], $5h[$54])
Return
EndIf
RegWrite($4k, "DenyDeviceIDs", "REG_DWORD", 1)
RegWrite($4k, "DenyDeviceIDsRetroactive", "REG_DWORD", 0)
Local $5p = $4k & "\" & $4l
Local $5w = 1
While 1
Local $5x = RegRead($5p, String($5w))
If @error Then ExitLoop
If $5x = $5v Then
MsgBox(64, $5h[$5e], "HW ID này đã tồn tại trong danh sách!")
Return
EndIf
$5w += 1
WEnd
RegWrite($5p, String($5w), "REG_SZ", $5v)
GUICtrlSetData($3x, "")
MsgBox(64, $5h[$5c], $5h[$55])
_nz()
EndFunc
Func _o1()
Local $26 = _lg($40)
If $26 = -1 Then
MsgBox(48, $5h[$5e], $5h[$56])
Return
EndIf
Local $37 = _l3($40, $26)
If $37 = "" Then Return
Local $5p = $4k & "\" & $4l
Local $5r = 1
Local $5y = False
While 1
Local $5s = RegEnumVal($5p, $5r)
If @error Then ExitLoop
Local $5t = RegRead($5p, $5s)
If StringStripWS($5t, 3) = StringStripWS($37, 3) Then
RegDelete($5p, $5s)
$5y = True
ExitLoop
EndIf
$5r += 1
WEnd
If $5y Then
_o2()
MsgBox(64, $5h[$5c], $5h[$57])
Local $5z = 0
$5r = 1
While 1
Local $60 = RegEnumVal($5p, $5r)
If @error Then ExitLoop
$5z += 1
$5r += 1
WEnd
If $5z = 0 Then
RegWrite($4k, "DenyDeviceIDs", "REG_DWORD", 0)
EndIf
_nz()
Else
MsgBox(16, $5h[$5d], $5h[$58] & @CRLF & $5h[$5e] & ": " & $37)
EndIf
EndFunc
Func _o2()
Local $5p = $4k & "\" & $4l
Local $61[1000]
Local $5q = 0
Local $5r = 1
While 1
Local $x = RegEnumVal($5p, $5r)
If @error Then ExitLoop
$61[$5q] = RegRead($5p, $x)
$5q += 1
$5r += 1
WEnd
RegDelete($5p)
If $5q > 0 Then
For $62 = 0 To $5q - 1
RegWrite($5p, String($62 + 1), "REG_SZ", $61[$62])
Next
EndIf
EndFunc
_nt()
