#pragma once

#include <byo/stun/stun.h>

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
static inline stun_view_t
view_subview(stun_view_t v, size_t offset, size_t capacity) {
  // clamp to what's left of the parent
  if (offset >= v.size) {
    return (stun_view_t){.size = 0, .data = v.data + v.size};
  }
  size_t const available = v.size - offset;
  size_t const actual = capacity < available ? capacity : available;
  return (stun_view_t){.size = actual, .data = v.data + offset};
}
