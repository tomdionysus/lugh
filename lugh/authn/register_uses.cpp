//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/authn/register_uses.h"

#include <optional>
#include <utility>

#include "lugh/core/waits.h"

namespace lugh::authn {

namespace {

using dannan::agree::Changed;
using Held = std::optional<dannan::agree::Bytes>;
using Agreed = dannan::agree::Outcome;
using Slots = Uses::Slots;

dannan::agree::Name name_of(const std::string& factor_id) { return {factor_id.begin(), factor_id.end()}; }

// A number in its own width, the highest byte first.
template <typename Number>
dannan::agree::Bytes encoded(Number number) {
  dannan::agree::Bytes out(sizeof(Number));
  for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(number >> (8 * (out.size() - 1 - i)));
  return out;
}

template <typename Number>
std::optional<Number> decoded(const dannan::agree::Bytes& bytes) {
  if (bytes.size() != sizeof(Number)) return std::nullopt;
  Number number = 0;
  for (const auto byte : bytes) number = static_cast<Number>((number << 8) | byte);
  return number;
}

// A register that nothing was written to holds none; one that holds something else is not read as if it did.
template <typename Number>
bool readable(const Held& held) {
  return !held || decoded<Number>(*held).has_value();
}

Held first_of(const Agreed& agreed) { return agreed.values.empty() ? std::nullopt : agreed.values.front(); }

constexpr auto kUnreadable = "what was used of the factor cannot be read";

// Not carried out, or not known to be: only `unknown` says that it may have been. Half the nodes silent leave no majority; any
// other reason is in the log.
template <typename T>
Outcome<T> not_settled(const Agreed& agreed) {
  if (agreed.unknown) return Outcome<T>::failure(Fault::timed_out, "no answer came, and it may have been carried out");
  const auto silent = agreed.silent.size();
  if (silent != 0 && silent >= agreed.accepted.size() + agreed.refused.size()) return waiting_for<T>(Waits::no_majority);
  return Outcome<T>::failure(Fault::unavailable, "the nodes did not settle it");
}

}  // namespace

RegisterUses::RegisterUses(std::shared_ptr<dannan::status::LogSink> log, dannan::agree::Registers& registers)
    : _logger(std::move(log), "uses"), _registers(registers) {}

void RegisterUses::step_take(std::string factor_id, std::uint64_t step, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  auto take = [step](const Held& held) {
    Changed out;
    const auto last = held ? decoded<std::uint64_t>(*held) : std::nullopt;
    if (held && (!last || step <= *last))
      out.decline = true;
    else
      out.values = {encoded(step)};
    return out;
  };
  _registers.change(name_of(factor_id), std::move(take), deadline, std::move(executor),
                    [logger = _logger, factor_id, done = std::move(done)](const Agreed& agreed) {
                      if (agreed.committed) return done(Outcome<>::success());
                      if (agreed.declined && readable<std::uint64_t>(first_of(agreed))) return done(Outcome<>::failure(Fault::refused, "that step was taken"));
                      if (agreed.declined) {
                        logger.error("the register of factor " + factor_id + " holds no step");
                        return done(Outcome<>::failure(Fault::failed, kUnreadable));
                      }
                      logger.warn("no step was taken of factor " + factor_id + (agreed.unknown ? ", or one was and no answer came: " : ": ") + agreed.why);
                      done(not_settled<Nothing>(agreed));
                    });
}

void RegisterUses::slot_take(std::string factor_id, std::size_t slot, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) {
  if (slot >= kMostSlots) return answer_now(executor, std::move(done), Outcome<Slots>::failure(Fault::invalid, "no such slot"));
  auto take = [bit = static_cast<Slots>(1u << slot)](const Held& held) {
    Changed out;
    const auto used = held ? decoded<Slots>(*held) : Slots{0};
    if (!used || (*used & bit) != 0)
      out.decline = true;
    else
      out.values = {encoded(static_cast<Slots>(*used | bit))};
    return out;
  };
  _registers.change(name_of(factor_id), std::move(take), deadline, std::move(executor),
                    [logger = _logger, factor_id, done = std::move(done)](const Agreed& agreed) {
                      const auto held = first_of(agreed);
                      if ((agreed.committed && !held) || ((agreed.committed || agreed.declined) && !readable<Slots>(held))) {
                        logger.error("the register of factor " + factor_id + " holds no slots");
                        return done(Outcome<Slots>::failure(Fault::failed, kUnreadable));
                      }
                      if (agreed.committed) return done(Outcome<Slots>::success(*decoded<Slots>(*held)));
                      if (agreed.declined) return done(Outcome<Slots>::failure(Fault::refused, "that slot was taken"));
                      logger.warn("no slot was taken of factor " + factor_id + (agreed.unknown ? ", or one was and no answer came: " : ": ") + agreed.why);
                      done(not_settled<Slots>(agreed));
                    });
}

void RegisterUses::slots_used(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<Slots>> done) {
  _registers.read(name_of(factor_id), deadline, std::move(executor), [logger = _logger, factor_id, done = std::move(done)](const Agreed& agreed) {
    if (!agreed.committed) {
      logger.debug("the slots used of factor " + factor_id + " were not read: " + agreed.why);
      return done(not_settled<Slots>(agreed));
    }
    const auto held = first_of(agreed);
    if (!held) return done(Outcome<Slots>::success(Slots{0}));
    const auto used = decoded<Slots>(*held);
    if (used) return done(Outcome<Slots>::success(*used));
    logger.error("the register of factor " + factor_id + " holds no slots");
    done(Outcome<Slots>::failure(Fault::failed, kUnreadable));
  });
}

void RegisterUses::forget(std::string factor_id, Deadline deadline, Executor executor, Done<Outcome<>> done) {
  _registers.forget(name_of(factor_id), deadline, std::move(executor), [logger = _logger, factor_id, done = std::move(done)](const Agreed& agreed) {
    if (agreed.committed) return done(Outcome<>::success());
    logger.debug("what was used of factor " + factor_id + " was not forgotten" + (agreed.unknown ? ", or was and no answer came: " : ": ") + agreed.why);
    done(not_settled<Nothing>(agreed));
  });
}

}  // namespace lugh::authn
