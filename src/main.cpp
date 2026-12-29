#include "ui/MainWindow.h"

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    nyx::MainWindow win;
    if (!win.Create(hInstance, nCmdShow)) {
        CoUninitialize();
        return 1;
    }
    int code = win.RunMessageLoop();
    CoUninitialize();
    return code;
}
