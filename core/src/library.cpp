#include "pmcore.h"

uint32_t pm_version(void)
{
    return (uint32_t{PM_VERSION_MAJOR} << 16) | (uint32_t{PM_VERSION_MINOR} << 8) | uint32_t{PM_VERSION_PATCH};
}
