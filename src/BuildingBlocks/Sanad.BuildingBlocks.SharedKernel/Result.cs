namespace Sanad.BuildingBlocks.SharedKernel;

public sealed record SanadError(string Code, string Message)
{
    public static readonly SanadError None = new(string.Empty, string.Empty);
    public static SanadError Validation(string code, string message) => new(code, message);
    public static SanadError Unauthorized(string message) => new("Auth.Unauthorized", message);
    public static SanadError Forbidden(string message) => new("Auth.Forbidden", message);
    public static SanadError NotFound(string code, string message) => new(code, message);
    public static SanadError Conflict(string code, string message) => new(code, message);
}

public class Result
{
    protected Result(bool isSuccess, SanadError error)
    {
        if (isSuccess && error != SanadError.None)
        {
            throw new InvalidOperationException("A successful result cannot carry an error.");
        }

        if (!isSuccess && error == SanadError.None)
        {
            throw new InvalidOperationException("A failed result must specify an error.");
        }

        IsSuccess = isSuccess;
        Error = error;
    }

    public bool IsSuccess { get; }
    public bool IsFailure => !IsSuccess;
    public SanadError Error { get; }

    public static Result Success() => new(true, SanadError.None);
    public static Result Failure(SanadError error) => new(false, error);
    public static Result<TValue> Success<TValue>(TValue value) => new(value, true, SanadError.None);
    public static Result<TValue> Failure<TValue>(SanadError error) => new(default, false, error);
}

public sealed class Result<TValue> : Result
{
    private readonly TValue? _value;

    internal Result(TValue? value, bool isSuccess, SanadError error)
        : base(isSuccess, error)
    {
        _value = value;
    }

    public TValue Value => IsSuccess
        ? _value!
        : throw new InvalidOperationException($"Cannot access value of failed result '{Error.Code}'.");
}
