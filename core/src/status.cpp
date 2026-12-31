#include "pmcore.h"

const char* pm_status_message(pm_status status)
{
    switch (status) {
    case PM_OK: return "Success";
    case PM_ERR_INVALID_ARG: return "Invalid argument";
    case PM_ERR_NO_MEMORY: return "Out of memory";
    case PM_ERR_LOCKED: return "The vault is locked";
    case PM_ERR_WRONG_CREDENTIALS: return "Wrong master password or secret key";
    case PM_ERR_CORRUPT: return "The data is damaged or was changed";
    case PM_ERR_NOT_FOUND: return "Not found";
    case PM_ERR_STORAGE: return "The storage could not be read or written";
    case PM_ERR_OFFLINE: return "The storage is offline";
    case PM_ERR_CONFLICT: return "The data was changed by another device";
    case PM_ERR_UNSUPPORTED_VERSION: return "The data needs a newer version of the app";
    case PM_ERR_CANCELLED: return "Cancelled";
    case PM_ERR_INTERNAL: return "Internal error";
    case PM_ERR_IN_USE: return "The vault is already open in another program";
    case PM_ERR_KEY_CHANGED: return "The vault key was replaced on another device, so unlock the vault again";
    default: return "Unknown status";
    }
}
