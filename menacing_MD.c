#include <ntddk.h>
#include <ntddmou.h>
#include <ntifs.h>
#include <hidport.h>
#include <math.h>
#include <intrin.h> 

typedef struct _HID_DEVICE_EXTENSION {
    PDEVICE_OBJECT Self;
    PVOID ClassService;
} HID_DEVICE_EXTENSION, *PHID_DEVICE_EXTENSION;

typedef struct _HID_INPUT_REPORT {
    UCHAR ReportId;
    ULONG ReportBufferLen;
} HID_INPUT_REPORT, *PHID_INPUT_REPORT;

typedef struct _MOUSE_INPUT_DATA {
    LONG LastX;
    LONG LastY;
    ULONG Buttons;
    
    LONG x;
    LONG y;
} MOUSE_INPUT_DATA, *PMOUSE_INPUT_DATA;

typedef NTSTATUS (NTAPI* pfnZwDelayExecution)(BOOLEAN, PLARGE_INTEGER);
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);
VOID DriverUnload(PDRIVER_OBJECT DriverObject);
NTSTATUS CreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS DeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS FindMouseDeviceExtension();
VOID RandomizeDriverBehavior();
VOID StealthInjectMouseInput(LONG dx, LONG dy);
VOID DecryptCriticalFunctions();
VOID ReencryptFunctions();
VOID GenerateJunkCode();

NTSTATUS FindMouseDeviceExtension() {
    UNICODE_STRING targetDevice;
    RtlInitUnicodeString(&targetDevice, L"\\Driver\\mouclass");
    
    PDRIVER_OBJECT pDriverObject = NULL;
    NTSTATUS status = ObReferenceObjectByName(
        &targetDevice,
        OBJ_CASE_INSENSITIVE,
        NULL,
        0,
        *IoDriverObjectType,
        KernelMode,
        NULL,
        (PVOID*)&pDriverObject);
    
    if (NT_SUCCESS(status)) {
        PDEVICE_OBJECT pDeviceObject = pDriverObject->DeviceObject;
        while (pDeviceObject) {
            PHID_DEVICE_EXTENSION pExtension = (PHID_DEVICE_EXTENSION)pDeviceObject->DeviceExtension;
            if (pExtension && pExtension->Self == pDeviceObject) {
                g_pMouseExtension = pExtension;
                break;
            }
            pDeviceObject = pDeviceObject->NextDevice;
        }
        ObDereferenceObject(pDriverObject);
    }
    return g_pMouseExtension ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static pfnZwDelayExecution DynamicDelayExecution = NULL;
static PHID_DEVICE_EXTENSION g_pMouseExtension = NULL;
static KSPIN_LOCK g_InputSpinLock;
static ULONG g_DriverSignature = 0;
static CHAR g_RandomDeviceName[16] = {0};
static ULONG g_OperationCounter = 0;
static ULONG g_LastMemoryRealloc = 0;

VOID GenerateRandomSignature() {
    LARGE_INTEGER counter;
    KeQueryPerformanceCounter(&counter);
    g_DriverSignature = (counter.LowPart ^ counter.HighPart) & 0xFFFF;
}

VOID GenerateRandomDeviceName() {
    const CHAR charset[] = "abcdefghijklmnopqrstABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    LARGE_INTEGER counter;
    KeQueryPerformanceCounter(&counter);
    
    for (int i = 0; i < 15; i++) {
        g_RandomDeviceName[i] = charset[counter.LowPart % (sizeof(charset) - 1)];
        counter.LowPart = (counter.LowPart >> 8) | (counter.HighPart << 24);
        counter.HighPart >>= 8;
    }
    g_RandomDeviceName[15] = '\0';
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    GenerateRandomSignature();
    GenerateRandomDeviceName();

    UNICODE_STRING fileName;
    OBJECT_ATTRIBUTES objAttributes;
    IO_STATUS_BLOCK ioStatusBlock;
    HANDLE fileHandle;
    
    RtlInitUnicodeString(&fileName, L"\\DosDevices\\C:\\Windows\\Temp\\mouse_device.dat");
    InitializeObjectAttributes(&objAttributes, &fileName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    
    NTSTATUS fileStatus = ZwCreateFile(
        &fileHandle,
        GENERIC_WRITE,
        &objAttributes,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        0,
        FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0);
        
    if (NT_SUCCESS(fileStatus)) {
        ZwWriteFile(fileHandle, NULL, NULL, NULL, &ioStatusBlock, 
                   g_RandomDeviceName, (ULONG)strlen(g_RandomDeviceName), NULL, NULL);
        ZwClose(fileHandle);
    }
    
    UNICODE_STRING zwDelayName;
    RtlInitUnicodeString(&zwDelayName, L"ZwDelayExecution");
    DynamicDelayExecution = (pfnZwDelayExecution)MmGetSystemRoutineAddress(&zwDelayName);
    if (!DynamicDelayExecution) {
        return STATUS_ENTRYPOINT_NOT_FOUND;
    }
    
    KeInitializeSpinLock(&g_InputSpinLock);
    UNICODE_STRING devName, symLink;
    WCHAR devNameBuffer[32];
    WCHAR symLinkBuffer[32];
    
    swprintf(devNameBuffer, L"\\Device\\MouseDriver_%S", g_RandomDeviceName);
    swprintf(symLinkBuffer, L"\\DosDevices\\MouseDriver_%S", g_RandomDeviceName);
    
    RtlInitUnicodeString(&devName, devNameBuffer);
    RtlInitUnicodeString(&symLink, symLinkBuffer);

    PDEVICE_OBJECT DeviceObject;
    NTSTATUS status;

    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &DeviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(DeviceObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = CreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = CreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}

VOID RandomizeDriverBehavior() {
    LARGE_INTEGER delay;
    delay.QuadPart = -10000 * (50 + (ULONG)(-100 * log(1.0 - (KeQueryInterruptTime() % 10000)/10000.0)));
    KeDelayExecutionThread(KernelMode, FALSE, &delay);
    
    if ((KeQueryInterruptTime() % 5) == 0) {
        DecryptCriticalFunctions();
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_InputSpinLock, &oldIrql);
        if (g_pMouseExtension) {
            ObDereferenceObject(g_pMouseExtension->Self);
            g_pMouseExtension = NULL;
        }
        FindMouseDeviceExtension();
        KeReleaseSpinLock(&g_InputSpinLock, oldIrql);
        ReencryptFunctions();
    }
}

__declspec(naked) VOID CleanCallStack() {
    __asm {
        mov eax, [esp+4]
        push ebp
        mov ebp, esp
        sub esp, __LOCAL_SIZE
        push eax
        ret
    }
}

VOID RandomSpinLockPattern() {
    ULONGLONG pattern = KeQueryInterruptTime() % 4;
    KIRQL oldIrql;
    KLOCK_QUEUE_HANDLE lockHandle;
    
    switch (pattern) {
        case 0: KeAcquireSpinLock(&g_InputSpinLock, &oldIrql); break;
        case 1: KeAcquireSpinLockAtDpcLevel(&g_InputSpinLock); oldIrql = DISPATCH_LEVEL; break;
        case 2: KeAcquireInStackQueuedSpinLock(&g_InputSpinLock, &lockHandle); break;
        default: KeAcquireSpinLock(&g_InputSpinLock, &oldIrql); break;
    }
    
    PHID_INPUT_REPORT inputReport = (PHID_INPUT_REPORT)ExAllocatePoolWithTag(
        NonPagedPool, 
        sizeof(HID_INPUT_REPORT) + sizeof(MOUSE_INPUT_DATA), 
        'rDvm');
    
    if (inputReport) {
        LONG dx = (KeQueryInterruptTime() % 10) - 5;
        LONG dy = ((KeQueryInterruptTime() >> 8) % 10) - 5;

        PMOUSE_INPUT_DATA pData = (PMOUSE_INPUT_DATA)(inputReport + 1);
        pData->LastX = dx;
        pData->LastY = dy;
        pData->Buttons = 0;
        
        inputReport->ReportId = 0;
        inputReport->ReportBufferLen = sizeof(MOUSE_INPUT_DATA);
        
        g_pMouseExtension->ClassService(
            g_pMouseExtension->Self,
            (PCHAR)pData,
            inputReport,
            HidP_Input);
        
        ExFreePoolWithTag(inputReport, 'rDvm');
    }
    
    switch (pattern) {
        case 0: KeReleaseSpinLock(&g_InputSpinLock, oldIrql); break;
        case 1: KeReleaseSpinLockFromDpcLevel(&g_InputSpinLock); break;
        case 2: KeReleaseInStackQueuedSpinLock(&lockHandle); break;
        default: KeReleaseSpinLock(&g_InputSpinLock, oldIrql); break;
    }
}

VOID StealthInjectMouseInput(LONG dx, LONG dy) {
    CleanCallStack();
    RandomizeDriverBehavior();
    
    if (!g_pMouseExtension) {
        FindMouseDeviceExtension();
        if (!g_pMouseExtension) return;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_InputSpinLock, &oldIrql);
    
    PHID_INPUT_REPORT inputReport = (PHID_INPUT_REPORT)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        sizeof(HID_INPUT_REPORT) + sizeof(MOUSE_INPUT_DATA), 
        'rDvm');
    if (!inputReport) {
        KdPrint(("Failed to allocate input report\n"));
        KeReleaseSpinLock(&g_InputSpinLock, oldIrql);
        return;
    }
    
    PMOUSE_INPUT_DATA pData = (PMOUSE_INPUT_DATA)(inputReport + 1);
    pData->LastX = dx;
    pData->LastY = dy;
    pData->Buttons = 0;
    pData->x = dx;
    pData->y = dy;
    
    inputReport->ReportId = 0;
    inputReport->ReportBufferLen = sizeof(MOUSE_INPUT_DATA);
    
    g_pMouseExtension->ClassService(
        g_pMouseExtension->Self,
        (PCHAR)pData,
        inputReport,
        HidP_Input);
    
    ExFreePoolWithTag(inputReport, 'rDvm');
    
    KeReleaseSpinLock(&g_InputSpinLock, oldIrql);
}

#define DUMMY_IOCTL_BASE 0x8300
#define IOCTL_MOUSE_MOVE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MAX_DUMMY_IOCTLS 5
#define MEMORY_REALLOC_INTERVAL 1000

VOID RandomMemoryReallocation() {
    if (++g_OperationCounter - g_LastMemoryRealloc > MEMORY_REALLOC_INTERVAL) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_InputSpinLock, &oldIrql);
        
        if (g_pMouseExtension) {
            ObDereferenceObject(g_pMouseExtension->Self);
            g_pMouseExtension = NULL;
        }
        FindMouseDeviceExtension();
        
        g_LastMemoryRealloc = g_OperationCounter;
        KeReleaseSpinLock(&g_InputSpinLock, oldIrql);
    }
}

NTSTATUS CreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    MOUSE_INPUT_DATA* inputData;
    ULONG inputDataLength;

    if ((KeQueryInterruptTime() % 10) == 0) {
        RandomMemoryReallocation();
    }

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_MOUSE_MOVE:
            inputData = (MOUSE_INPUT_DATA*)Irp->AssociatedIrp.SystemBuffer;
            inputDataLength = stack->Parameters.DeviceIoControl.InputBufferLength;
            
            if (inputDataLength >= sizeof(MOUSE_INPUT_DATA)) {
                LONG jitterX = (LONG)(sin(KeQueryInterruptTime() * 0.001) * (3.0 + (KeQueryInterruptTime() % 100)/100.0));
                LONG jitterY = (LONG)(cos(KeQueryInterruptTime() * 0.0013) * 3.0);
                
                StealthInjectMouseInput(
                    inputData->x + jitterX,
                    inputData->y + jitterY);
            }
            break;
            
        case DUMMY_IOCTL_BASE + 0:
        case DUMMY_IOCTL_BASE + 1:
        case DUMMY_IOCTL_BASE + 2:
        case DUMMY_IOCTL_BASE + 3:
        case DUMMY_IOCTL_BASE + 4:
            
            break;
            
        default:
            return STATUS_INVALID_PARAMETER;
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    if (DynamicDelayExecution) {
        DynamicDelayExecution = NULL;
    }

    LARGE_INTEGER delay;
    delay.QuadPart = -10000 * 100;
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    GenerateJunkCode();

    UNICODE_STRING symLink;
    WCHAR symLinkBuffer[32];
    
    swprintf(symLinkBuffer, L"\\DosDevices\\MouseDriver_%S", g_RandomDeviceName);
    RtlInitUnicodeString(&symLink, symLinkBuffer);
    IoDeleteSymbolicLink(&symLink);
    IoDeleteDevice(DriverObject->DeviceObject);
}


VOID DecryptCriticalFunctions() {
    PMDL pMdl = IoAllocateMdl((PVOID)StealthInjectMouseInput, 
        (ULONG)((ULONG_PTR)RandomSpinLockPattern - (ULONG_PTR)StealthInjectMouseInput),
        FALSE, FALSE, NULL);
    if (pMdl) {
        MmProbeAndLockPages(pMdl, KernelMode, IoModifyAccess);
        PVOID pMapped = MmMapLockedPagesSpecifyCache(pMdl, KernelMode,
            MmNonCached, NULL, FALSE, NormalPagePriority);
        if (pMapped) {
            
            for (ULONG i = 0; i < pMdl->ByteCount; i++) {
                ((PUCHAR)pMapped)[i] ^= 0xAA;
            }
            MmUnmapLockedPages(pMapped, pMdl);
        }
        MmUnlockPages(pMdl);
        IoFreeMdl(pMdl);
    }
}


VOID ReencryptFunctions() {
    
    PMDL pMdl = IoAllocateMdl((PVOID)StealthInjectMouseInput, 
        (ULONG)((ULONG_PTR)RandomSpinLockPattern - (ULONG_PTR)StealthInjectMouseInput),
        FALSE, FALSE, NULL);
    if (pMdl) {
        MmProbeAndLockPages(pMdl, KernelMode, IoModifyAccess);
        PVOID pMapped = MmMapLockedPagesSpecifyCache(pMdl, KernelMode,
            MmNonCached, NULL, FALSE, NormalPagePriority);
        if (pMapped) {
            for (ULONG i = 0; i < pMdl->ByteCount; i++) {
                ((PUCHAR)pMapped)[i] ^= 0xAA;
            }
            MmUnmapLockedPages(pMapped, pMdl);
        }
        MmUnlockPages(pMdl);
        IoFreeMdl(pMdl);
    }
}

__declspec(noinline) VOID GenerateJunkCode() {
    volatile ULONG junk = 0;
    for (int i = 0; i < 4; i++) {
        junk += __readcr0() ^ __readcr3();
        junk = _rotl(junk, 8);
    }
}
