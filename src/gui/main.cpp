#include "gui.h"
#include "compat.h"
#include <cstdlib>
#include <ctime>

#ifdef _WIN32
#include <windows.h>
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    srand((unsigned int)time(NULL));

    if (os_supports_coinitialize_ex()) {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    } else {
        CoInitialize(NULL);
    }

    SentinelUI ui;
    ui.show();

    int result = Fl::run();

    CoUninitialize();
    return result;
}
#else
int main(int argc, char* argv[]) {
    srand((unsigned int)time(NULL));

    Fl::args(argc, argv);
    Fl::scheme("plastic");

    SentinelUI ui;
    ui.show();

    return Fl::run();
}
#endif
