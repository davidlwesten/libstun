#pragma once

#include <stddef.h>
#include <stdint.h>

// Buffers as the wire formats read and write them

typedef struct const_view {
  size_t size;
  uint8_t const *data;
} const_view_t;

typedef struct view {
  size_t size;
  uint8_t *data;
} view_t;

/**
 * @brief Create a subview starting at an offset with a given capacity
 *
 * The subview starts at `v.data + offset` and has the given `capacity`. If
 * `offset + capacity` would exceed the parent view's size, the subview is
 * truncated to fit.
 *
 * @param[in] v        The parent view
 * @param[in] offset   Where the subview starts, from the parent's start
 * @param[in] capacity How much room the subview has
 *
 * @returns A view into the parent buffer
 */
static inline view_t view_subview(view_t v, size_t offset, size_t capacity) {
  // clamp to what's left of the parent
  if (offset >= v.size) {
    return (view_t){.size = 0, .data = v.data + v.size};
  }
  size_t const available = v.size - offset;
  size_t const actual = capacity < available ? capacity : available;
  return (view_t){.size = actual, .data = v.data + offset};
}
